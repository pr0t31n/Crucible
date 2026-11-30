"""OpenVAS/GVM API routes — configuration, scan management, import/export."""

import datetime
import ipaddress
import json
import logging
import os
import secrets as _secrets
import shutil
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from flask import Blueprint, request, jsonify, send_file, abort, make_response
from werkzeug.utils import secure_filename

from config import GVM_DEFAULT_SOCKET, GVM_DEFAULT_PORT, GVM_POLL_INTERVAL
from models.project import get_tool_output_dir
from routes._helpers import require_project, get_ext
from parsers.openvas import _OPENVAS_TITLE_MAP_LOWER

openvas_bp = Blueprint("openvas", __name__)
log = logging.getLogger("crucible.routes.openvas")


# ── Title / severity helpers ────────────────────────────────────


def _normalize_openvas_title(title):
    mapped = _OPENVAS_TITLE_MAP_LOWER.get((title or "").strip().lower())
    return mapped if mapped else title


def _cvss_to_risk(score):
    if score is None:
        return "INFO"
    try:
        s = float(score)
    except (ValueError, TypeError):
        return "INFO"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0.0:
        return "LOW"
    return "INFO"


_THREAT_MAP = {
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "log": "INFO",
    "debug": "INFO",
    "alarm": "CRITICAL",
    "error": "INFO",
}


# ── Directory / registration helpers ────────────────────────────


def _openvas_dir(project_id, scope=None):
    d = get_tool_output_dir(project_id, "openvas", scope=scope)
    if d:
        Path(d).mkdir(parents=True, exist_ok=True)
        return d
    from models.project import get_project
    proj = get_project(project_id)
    if proj:
        proj_dir = proj.get("project_dir", "")
        if proj_dir:
            ov = Path(proj_dir) / "openvas"
            ov.mkdir(parents=True, exist_ok=True)
            return str(ov)
    return None


def _openvas_scope(project_id):
    from models.project import get_project
    proj = get_project(project_id)
    if not proj:
        return "external"
    active = proj.get("active_scopes", [])
    scope_tools = proj.get("scope_tools", {})
    for scope in ("external", "internal"):
        if scope in active:
            tools = scope_tools.get(scope, [])
            if "openvas" in tools or "ss3" in tools:
                return scope
    if "external" in active:
        return "external"
    return active[0] if active else "external"


def _register_openvas_tool(project_id, openvas_dir):
    from models.project import get_project, update_project
    proj = get_project(project_id)
    if not proj:
        return
    odir = str(openvas_dir)
    tool_dirs = dict(proj.get("tool_dirs", {}))
    scope_tool_dirs = dict(proj.get("scope_tool_dirs", {}))
    tools = list(proj.get("tools", []))

    if tool_dirs.get("openvas") == odir and "openvas" in tools:
        return

    tool_dirs["openvas"] = odir
    if "openvas" not in tools:
        tools.append("openvas")

    scope = _openvas_scope(project_id)
    if scope in scope_tool_dirs:
        scope_tool_dirs[scope] = dict(scope_tool_dirs[scope])
        scope_tool_dirs[scope]["openvas"] = odir
    else:
        scope_tool_dirs[scope] = {"openvas": odir}

    update_project(project_id, {
        "tool_dirs": tool_dirs,
        "scope_tool_dirs": scope_tool_dirs,
        "tools": tools,
    })


# ── Config / client helpers ─────────────────────────────────────


def _load_config(project):
    proj_dir = project.get("project_dir", "")
    cfg_file = Path(proj_dir) / "openvas_settings.json"
    if cfg_file.exists():
        with open(cfg_file) as f:
            return json.load(f)
    return {
        "gvm_socket_path": GVM_DEFAULT_SOCKET,
        "gvm_host": "",
        "gvm_port": GVM_DEFAULT_PORT,
        "gvm_username": "",
        "gvm_password": "",
        "gvm_connection_mode": "socket",
        "scan_config": "",
        "min_qod": 70,
        "verify_ssl": False,
    }


def _make_client(cfg):
    from services.openvas_client import OpenVASClient
    mode = (cfg.get("gvm_connection_mode") or "socket").lower()
    username = (cfg.get("gvm_username") or "").strip()
    password = (cfg.get("gvm_password") or "").strip()
    if not username:
        return None
    if mode == "tls":
        host = (cfg.get("gvm_host") or "").strip()
        if not host:
            return None
        return OpenVASClient(
            host=host,
            port=int(cfg.get("gvm_port") or GVM_DEFAULT_PORT),
            username=username,
            password=password,
        )
    socket_path = (cfg.get("gvm_socket_path") or "").strip() or None
    return OpenVASClient(
        socket_path=socket_path,
        username=username,
        password=password,
    )


def _require_openvas_client(project_id):
    project = require_project(project_id)
    cfg = _load_config(project)
    client = _make_client(cfg)
    if not client:
        abort(make_response(jsonify({"error": "OpenVAS/GVM not configured"}), 400))
    return project, cfg, client


# ── Scope helpers ───────────────────────────────────────────────


def _extract_hosts_from_xml(openvas_file):
    hosts = set()
    try:
        tree = ET.parse(str(openvas_file))
        root = tree.getroot()
        for result in root.iter("result"):
            host_el = result.find("host")
            if host_el is not None:
                ip = (host_el.text or "").strip()
                if ip:
                    hosts.add(ip)
    except Exception:
        pass
    return hosts


def _get_scope_ips(project_id):
    from models.project import get_project
    proj = get_project(project_id)
    if not proj:
        return set()

    scope_ips = set()
    scope_def = proj.get("scope_definition", {})

    for cidr in scope_def.get("network_cidrs", []):
        if not cidr:
            continue
        try:
            for addr in ipaddress.ip_network(cidr, strict=False):
                scope_ips.add(str(addr))
        except ValueError:
            scope_ips.add(cidr.strip())

    return scope_ips


# ── XML parser (route-level, with title normalization) ──────────


def _parse_openvas_xml(openvas_file, ov_dir, project_id):
    scope = _openvas_scope(project_id)

    from models.project import get_project
    _proj = get_project(project_id)
    _excluded_ips = set((_proj or {}).get("scope_definition", {}).get("exclusions", []))

    findings = []
    try:
        tree = ET.parse(str(openvas_file))
        root = tree.getroot()

        results = root.findall(".//results/result")
        if not results:
            results = root.findall(".//result")

        for result in results:
            name_el = result.find("name")
            raw_title = name_el.text.strip() if name_el is not None and name_el.text else "Unknown"
            title = _normalize_openvas_title(raw_title)

            host_el = result.find("host")
            ip = ""
            hostname = ""
            if host_el is not None:
                ip = (host_el.text or "").strip()
                hn_el = host_el.find("hostname")
                if hn_el is not None and hn_el.text:
                    hostname = hn_el.text.strip()

            if ip in _excluded_ips:
                continue

            port_num = 0
            protocol = "tcp"
            port_str = ""
            port_el = result.find("port")
            if port_el is not None and port_el.text:
                port_str = port_el.text.strip()
                if "/" in port_str:
                    parts = port_str.split("/", 1)
                    try:
                        port_num = int(parts[0])
                    except (ValueError, TypeError):
                        port_num = 0
                    protocol = parts[1] if len(parts) > 1 else "tcp"

            severity_val = None
            sev_el = result.find("severity")
            if sev_el is not None and sev_el.text:
                try:
                    severity_val = float(sev_el.text.strip())
                except (ValueError, TypeError):
                    pass

            threat_str = ""
            threat_el = result.find("threat")
            if threat_el is not None and threat_el.text:
                threat_str = threat_el.text.strip()

            if severity_val is not None and severity_val > 0:
                risk = _cvss_to_risk(severity_val)
            else:
                risk = _THREAT_MAP.get(threat_str.lower(), "INFO")

            if risk == "INFO":
                continue

            nvt_el = result.find("nvt")
            nvt_oid = ""
            nvt_name = raw_title
            cvss_vector = ""
            cves = []
            description = ""
            solution = ""
            tags_dict = {}
            see_also = []

            if nvt_el is not None:
                nvt_oid = nvt_el.get("oid", "")

                nvt_name_el = nvt_el.find("name")
                if nvt_name_el is not None and nvt_name_el.text:
                    nvt_name = nvt_name_el.text.strip()

                tags_el = nvt_el.find("tags")
                if tags_el is not None and tags_el.text:
                    for pair in tags_el.text.split("|"):
                        pair = pair.strip()
                        if "=" in pair:
                            k, v = pair.split("=", 1)
                            tags_dict[k.strip()] = v.strip()

                cvss_vector = tags_dict.get("cvss_base_vector", "")
                description = tags_dict.get("summary", "")
                solution = tags_dict.get("solution", "")

                refs_el = nvt_el.find("refs")
                if refs_el is not None:
                    for ref in refs_el.findall("ref"):
                        ref_type = (ref.get("type") or "").lower()
                        ref_id = ref.get("id", "")
                        if ref_type == "cve" and ref_id:
                            cves.append(ref_id)
                        elif ref_type == "url" and ref_id:
                            see_also.append(ref_id)

            desc_el = result.find("description")
            result_desc = ""
            if desc_el is not None and desc_el.text:
                result_desc = desc_el.text.strip()

            sol_el = result.find("solution")
            if sol_el is not None and sol_el.text:
                solution = sol_el.text.strip()

            _has_exploit = tags_dict.get("exploit_available", "").lower() == "true"

            exploit_details = []
            if _has_exploit:
                exploit_details.append({
                    "type": "openvas",
                    "nvt_oid": nvt_oid,
                })

            finding = {
                "id":                   str(uuid.uuid4()),
                "tool":                 "openvas",
                "title":                title,
                "scope":                scope,
                "datetime":             datetime.datetime.now().isoformat(),
                "ip":                   ip,
                "port":                 port_num,
                "hostname":             hostname,
                "risk":                 risk,
                "command":              f"OpenVAS NVT {nvt_oid}" if nvt_oid else "OpenVAS scan",
                "description":          description or result_desc,
                "output":               result_desc[:4096],
                "output_file":          "openvas/openvas_results.xml",
                "cves":                 ",".join(cves),
                "sources":              "openvas",
                "service":              port_str if port_str else protocol,
                "affected":             f"{ip}:{port_num}" if port_num else ip,
                "remediation":          solution,
                "exploitdb":            _has_exploit,
                "metasploit":           False,
                "exploit_details":      exploit_details,
                "nessus_plugin_id":     None,
                "nessus_plugin_name":   "",
                "cvss_score":           severity_val if severity_val and severity_val > 0 else None,
                "cvss_vector":          cvss_vector,
                "see_also":             see_also,
                "exploitability_ease":  "",
                "openvas_nvt_oid":      nvt_oid,
                "openvas_nvt_name":     nvt_name,
            }
            findings.append(finding)
    except Exception as exc:
        log.error("OpenVAS XML parse error: %s", exc)

    if findings:
        out_path = Path(ov_dir) / "openvas_findings.json"
        out_path.write_text(
            json.dumps(findings, indent=2, default=str) + "\n",
            encoding="utf-8",
        )
    return findings


# ── Live ingest / action items / status ─────────────────────────


def _openvas_ingest_live(project_id, findings, project):
    fe = get_ext("findings_engine")
    socketio = get_ext("socketio")
    from services.utils import project_room as _room
    room = _room(project_id)

    for f in findings:
        if fe:
            fe.add_live_finding(project_id, f, project=project)
        if socketio:
            socketio.emit("finding",
                          {"tool": "openvas", "finding": f},
                          room=room)


def _openvas_update_ai(project_id, project, status, detail=""):
    proj_dir = project.get("project_dir", "")
    if not proj_dir:
        return
    from models.action_items import load_action_items
    items = load_action_items(proj_dir)
    updated = False
    for item in items:
        if (item.get("recommended_tool") or "").lower() == "openvas":
            item["status"] = status
            if detail:
                item["_detail"] = detail
            item["updated"] = datetime.datetime.now().isoformat()
            if status == "complete":
                item["completed_at"] = datetime.datetime.now().isoformat()
            updated = True

    if updated:
        ai_path = Path(proj_dir) / "action_items.json"
        ai_path.write_text(
            json.dumps(items, indent=2, default=str) + "\n",
            encoding="utf-8",
        )

    socketio = get_ext("socketio")
    if socketio:
        from services.utils import project_room as _room
        socketio.emit("openvas_ai_status",
                      {"status": status, "detail": detail},
                      room=_room(project_id))


def _emit_openvas_tool_status(project_id, status, detail=""):
    socketio = get_ext("socketio")
    if not socketio:
        return
    from services.utils import project_room as _room
    socketio.emit("tool_status", {
        "project_id": project_id,
        "tool_id": "openvas",
        "status": status,
        "phase": detail or ("Import complete" if status == "complete" else ""),
    }, room=_room(project_id))
    pm = get_ext("process_manager")
    if pm:
        pm.set_status(project_id, "openvas", status)


# ── Session management (for api-connect flow) ──────────────────


_openvas_sessions = {}
_openvas_sessions_lock = threading.Lock()


def _store_openvas_session(client_ref_data):
    ref = _secrets.token_hex(16)
    with _openvas_sessions_lock:
        _openvas_sessions[ref] = {
            "data": client_ref_data,
            "created": time.time(),
        }
        expired = [k for k, v in _openvas_sessions.items()
                   if time.time() - v["created"] > 3600]
        for k in expired:
            _openvas_sessions.pop(k, None)
    return ref


def _get_openvas_session(ref):
    with _openvas_sessions_lock:
        entry = _openvas_sessions.get(ref)
        if entry:
            return entry.get("data")
        return None


# ── API routes ──────────────────────────────────────────────────


@openvas_bp.route("/api/openvas/config/<project_id>", methods=["GET", "POST"])
def openvas_config(project_id):
    project = require_project(project_id)
    proj_dir = project.get("project_dir", "")

    if request.method == "GET":
        cfg = _load_config(project)
        return jsonify(cfg)

    data = request.get_json(silent=True) or {}
    cfg_file = Path(proj_dir) / "openvas_settings.json"
    with open(cfg_file, "w") as f:
        json.dump(data, f, indent=2)
    return jsonify({"ok": True})


@openvas_bp.route("/api/openvas/test/<project_id>", methods=["POST"])
def openvas_test(project_id):
    project = require_project(project_id)
    body = request.get_json(silent=True) or {}

    from services.openvas_client import OpenVASClient

    inline_client = None
    socket_path = (body.get("gvm_socket_path") or "").strip() or None
    host = (body.get("gvm_host") or "").strip() or None
    port = int(body.get("gvm_port") or GVM_DEFAULT_PORT)
    username = (body.get("gvm_username") or "").strip()
    password = (body.get("gvm_password") or "").strip()

    if username and password:
        try:
            if host:
                inline_client = OpenVASClient(
                    host=host, port=port,
                    username=username, password=password,
                )
            else:
                inline_client = OpenVASClient(
                    socket_path=socket_path,
                    username=username, password=password,
                )
        except Exception:
            return jsonify({"ok": False, "message": "Failed to create GVM client"})

    if inline_client:
        result = inline_client.test_connection()
        try:
            inline_client.close()
        except Exception:
            pass
        return jsonify(result)

    cfg = _load_config(project)
    client = _make_client(cfg)
    if not client:
        return jsonify({"ok": False, "message": "OpenVAS/GVM not configured"})
    result = client.test_connection()
    try:
        client.close()
    except Exception:
        pass
    return jsonify(result)


@openvas_bp.route("/api/openvas/configs/<project_id>")
def openvas_configs(project_id):
    project, cfg, client = _require_openvas_client(project_id)
    try:
        with client:
            configs = client.list_scan_configs()
        return jsonify({"configs": configs})
    except Exception as e:
        log.error("Failed to list scan configs: %s", e)
        return jsonify({"error": "Internal error"}), 502


@openvas_bp.route("/api/openvas/scanners/<project_id>")
def openvas_scanners(project_id):
    project, cfg, client = _require_openvas_client(project_id)
    try:
        with client:
            scanners = client.list_scanners()
        return jsonify({"scanners": scanners})
    except Exception as e:
        log.error("Failed to list scanners: %s", e)
        return jsonify({"error": "Internal error"}), 502


@openvas_bp.route("/api/openvas/scan/<project_id>", methods=["POST"])
def openvas_scan(project_id):
    project, cfg, client = _require_openvas_client(project_id)
    data = request.get_json(silent=True) or {}

    name = data.get("name", f"Crucible-{project_id}")
    targets = data.get("targets", "")
    exclude_targets = data.get("exclude_targets", "")
    scan_config = data.get("scan_config", cfg.get("scan_config", ""))
    scanner_id = data.get("scanner_id", "")
    min_qod = int(data.get("min_qod", cfg.get("min_qod", 70)))

    if not targets:
        return jsonify({"error": "No targets specified"}), 400

    try:
        with client:
            target_id = client.create_target(
                name=f"{name}-targets",
                hosts=targets,
                exclude_hosts=exclude_targets or None,
            )
            if not target_id:
                return jsonify({"error": "Failed to create GVM target"}), 502

            task_id = client.create_task(
                name=name,
                config_id=scan_config or None,
                target_id=target_id,
                scanner_id=scanner_id or None,
            )
            if not task_id:
                return jsonify({"error": "Failed to create GVM task"}), 502

            report_id = client.start_task(task_id)
            if not report_id:
                return jsonify({"error": "Failed to start GVM task"}), 502

        ov_dir = _openvas_dir(project_id)
        if ov_dir:
            state = {
                "task_id": task_id,
                "target_id": target_id,
                "report_id": report_id,
                "status": "launched",
                "name": name,
                "targets": targets,
                "scan_config": scan_config,
                "scanner_id": scanner_id,
                "min_qod": min_qod,
                "started": datetime.datetime.now().isoformat(),
            }
            with open(Path(ov_dir) / "scan_state.json", "w") as f:
                json.dump(state, f, indent=2)

        _emit_openvas_tool_status(project_id, "running", "Scan launched")

        return jsonify({
            "task_id": task_id,
            "target_id": target_id,
            "report_id": report_id,
        })
    except Exception as e:
        log.error("OpenVAS scan launch failed: %s", e)
        return jsonify({"error": "Internal error"}), 502


@openvas_bp.route("/api/openvas/status/<project_id>")
def openvas_status(project_id):
    project, cfg, client = _require_openvas_client(project_id)

    ov_dir = _openvas_dir(project_id)
    state_file = Path(ov_dir) / "scan_state.json" if ov_dir else None
    if not state_file or not state_file.exists():
        return jsonify({"status": "no_scan", "message": "No active scan"})

    with open(state_file) as f:
        state = json.load(f)

    task_id = state.get("task_id")
    if not task_id:
        return jsonify({"status": "no_scan"})

    try:
        with client:
            info = client.get_task_status(task_id)
        state["status"] = info.get("status", "unknown")
        state["progress"] = info.get("progress", -1)
        if info.get("report_id"):
            state["report_id"] = info["report_id"]
        with open(state_file, "w") as f:
            json.dump(state, f, indent=2)
        return jsonify(info)
    except Exception as e:
        log.error("OpenVAS status check failed: %s", e)
        return jsonify({"error": "Internal error"}), 502


@openvas_bp.route("/api/openvas/export/<project_id>", methods=["POST"])
def openvas_export(project_id):
    project, cfg, client = _require_openvas_client(project_id)

    ov_dir = _openvas_dir(project_id)
    state_file = Path(ov_dir) / "scan_state.json" if ov_dir else None
    if not state_file or not state_file.exists():
        return jsonify({"error": "No scan to export"}), 400

    with open(state_file) as f:
        state = json.load(f)

    report_id = state.get("report_id")
    if not report_id:
        return jsonify({"error": "No report ID available"}), 400

    data = request.get_json(silent=True) or {}
    min_qod = int(data.get("min_qod", cfg.get("min_qod", 70)))

    try:
        with client:
            xml_str = client.get_report_xml(report_id, min_qod=min_qod)
        if not xml_str:
            return jsonify({"error": "Failed to retrieve report XML"}), 502

        out_file = Path(ov_dir) / "openvas_results.xml"
        out_file.write_text(xml_str, encoding="utf-8")

        state["export_file"] = str(out_file)
        with open(state_file, "w") as f:
            json.dump(state, f, indent=2)

        return jsonify({
            "ok": True,
            "file": str(out_file),
            "size": len(xml_str.encode("utf-8")),
        })
    except Exception as e:
        log.error("OpenVAS export failed: %s", e)
        return jsonify({"error": "Internal error"}), 502


@openvas_bp.route("/api/openvas/download/<project_id>")
def openvas_download(project_id):
    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        return jsonify({"error": "Project not found"}), 404

    xml_file = Path(ov_dir) / "openvas_results.xml"
    if not xml_file.exists():
        state_file = Path(ov_dir) / "scan_state.json"
        if state_file.exists():
            with open(state_file) as f:
                state = json.load(f)
            export_file = state.get("export_file")
            if export_file and Path(export_file).exists():
                return send_file(export_file, as_attachment=True)
        return jsonify({"error": "No export file available"}), 404

    return send_file(str(xml_file), as_attachment=True)


@openvas_bp.route("/api/openvas/parse/<project_id>", methods=["POST"])
def openvas_parse(project_id):
    from services.openvas_client import OpenVASClient

    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        return jsonify({"error": "Project not found"}), 404

    xml_file = Path(ov_dir) / "openvas_results.xml"
    if not xml_file.exists():
        return jsonify({"error": "No OpenVAS XML file to parse. Export first."}), 400

    findings = OpenVASClient.parse_openvas_xml(str(xml_file))
    out_path = Path(ov_dir) / "openvas_findings.json"
    OpenVASClient.save_findings(findings, str(out_path))

    return jsonify({
        "ok": True,
        "count": len(findings),
        "file": str(out_path),
    })


@openvas_bp.route("/api/openvas/upload/<project_id>", methods=["POST"])
def openvas_upload(project_id):
    project = require_project(project_id)

    f = request.files.get("file")
    force = request.form.get("force", "").lower() in ("true", "1", "yes")
    validate_only = request.form.get("validate_only", "").lower() in ("true", "1", "yes")
    if not f or not f.filename:
        return jsonify({"error": "No file provided"}), 400

    ext = Path(f.filename).suffix.lower()
    if ext != ".xml":
        return jsonify({"error": "Only .xml files accepted"}), 400

    tmp = tempfile.NamedTemporaryFile(suffix=".xml", delete=False)
    try:
        f.save(tmp.name)

        openvas_hosts = _extract_hosts_from_xml(tmp.name)
        scope_ips = _get_scope_ips(project_id)
        out_of_scope = sorted(openvas_hosts - scope_ips) if scope_ips else []
        in_scope_list = sorted(openvas_hosts & scope_ips) if scope_ips else sorted(openvas_hosts)

        if validate_only or (not force and out_of_scope):
            try:
                os.unlink(tmp.name)
            except Exception:
                pass
            return jsonify({
                "scope_warning":  len(out_of_scope) > 0,
                "all_in_scope":   len(out_of_scope) == 0,
                "out_of_scope":   out_of_scope,
                "in_scope":       in_scope_list,
                "total_hosts":    len(openvas_hosts),
                "scope_defined":  len(scope_ips) > 0,
            })

        ov_dir = _openvas_dir(project_id)
        if not ov_dir:
            ov_dir = project.get("project_dir", "/tmp")
        ov_path = Path(ov_dir)
        ov_path.mkdir(parents=True, exist_ok=True)
        xml_file = ov_path / "openvas_results.xml"

        shutil.move(tmp.name, str(xml_file))

        findings = _parse_openvas_xml(xml_file, ov_path, project_id)
        _register_openvas_tool(project_id, ov_path)
        _openvas_ingest_live(project_id, findings, project)
        _openvas_update_ai(project_id, project, "complete",
                           f"Imported from file — {len(findings)} findings")
        _emit_openvas_tool_status(project_id, "complete",
                                  f"Imported from file — {len(findings)} findings")

        socketio = get_ext("socketio")
        if socketio:
            from services.utils import project_room as _room
            socketio.emit("openvas_done",
                          {"status": "ok", "mode": "import",
                           "finding_count": len(findings)},
                          room=_room(project_id))

        return jsonify({"ok": True, "finding_count": len(findings)})
    except Exception:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass
        raise


@openvas_bp.route("/api/openvas/tasks/<project_id>")
def openvas_tasks(project_id):
    project, cfg, client = _require_openvas_client(project_id)

    tasks = []
    try:
        with client:
            client._ensure_connected()
            resp = client._gmp.get_tasks()
            for task_el in resp.findall("task"):
                task_id = task_el.get("id", "")
                name_el = task_el.find("name")
                name = name_el.text.strip() if name_el is not None and name_el.text else ""
                status_el = task_el.find("status")
                status = status_el.text.strip() if status_el is not None and status_el.text else "unknown"
                progress_el = task_el.find("progress")
                progress = -1
                if progress_el is not None and progress_el.text:
                    try:
                        progress = int(progress_el.text.strip())
                    except (ValueError, TypeError):
                        pass

                report_id = ""
                last_report = task_el.find("last_report")
                if last_report is not None:
                    rpt = last_report.find("report")
                    if rpt is not None:
                        report_id = rpt.get("id", "")

                tasks.append({
                    "id": task_id,
                    "name": name,
                    "status": status,
                    "progress": progress,
                    "report_id": report_id,
                    "can_import": status.lower() == "done",
                })
    except Exception as e:
        log.error("Failed to list GVM tasks: %s", e)
        ov_dir = _openvas_dir(project_id)
        if ov_dir:
            state_file = Path(ov_dir) / "scan_state.json"
            if state_file.exists():
                with open(state_file) as fh:
                    state = json.load(fh)
                tasks.append({
                    "id": state.get("task_id", ""),
                    "name": state.get("name", ""),
                    "status": state.get("status", "unknown"),
                    "progress": state.get("progress", -1),
                    "report_id": state.get("report_id", ""),
                    "can_import": state.get("status", "").lower() == "done",
                    "source": "local_state",
                })

    tasks.sort(key=lambda x: x.get("name", ""), reverse=False)
    return jsonify({"tasks": tasks})


@openvas_bp.route("/api/openvas/fetch/<project_id>", methods=["POST"])
def openvas_fetch(project_id):
    project, cfg, client = _require_openvas_client(project_id)
    data = request.get_json(silent=True) or {}
    task_id = data.get("task_id")
    if not task_id:
        return jsonify({"error": "task_id required"}), 400

    min_qod = int(data.get("min_qod", cfg.get("min_qod", 70)))

    try:
        with client:
            info = client.get_task_status(task_id)
            status = (info.get("status") or "").lower()
            if status not in ("done", "stopped", "stop requested"):
                return jsonify({
                    "error": "Task is not finished (status: %s)" % info.get("status", "unknown"),
                    "status": info.get("status", "unknown"),
                }), 400

            report_id = info.get("report_id")
            if not report_id:
                return jsonify({"error": "No report available for this task"}), 400

            xml_str = client.get_report_xml(report_id, min_qod=min_qod)
            if not xml_str:
                return jsonify({"error": "Failed to retrieve report XML"}), 502
    except Exception as e:
        log.error("OpenVAS fetch failed: %s", e)
        return jsonify({"error": "Internal error"}), 502

    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        ov_dir = project.get("project_dir", "/tmp")
    ov_path = Path(ov_dir)
    ov_path.mkdir(parents=True, exist_ok=True)

    xml_file = ov_path / "openvas_results.xml"
    xml_file.write_text(xml_str, encoding="utf-8")

    state = {
        "task_id": task_id,
        "report_id": report_id,
        "status": "fetched",
        "source": "server",
    }
    with open(ov_path / "scan_state.json", "w") as fh:
        json.dump(state, fh, indent=2)

    findings = _parse_openvas_xml(xml_file, ov_path, project_id)
    _register_openvas_tool(project_id, ov_path)
    _openvas_ingest_live(project_id, findings, project)
    _openvas_update_ai(project_id, project, "complete",
                       "Fetched from GVM server — %d findings" % len(findings))
    _emit_openvas_tool_status(project_id, "complete",
                              "Fetched from GVM server — %d findings" % len(findings))

    socketio = get_ext("socketio")
    if socketio:
        from services.utils import project_room as _room
        socketio.emit("openvas_done",
                      {"status": "ok", "mode": "fetch",
                       "finding_count": len(findings)},
                      room=_room(project_id))

    return jsonify({"ok": True, "finding_count": len(findings)})


@openvas_bp.route("/api/openvas/purge/<project_id>", methods=["DELETE"])
def openvas_purge(project_id):
    project = require_project(project_id)
    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        return jsonify({"error": "Project not found"}), 404

    ov_path = Path(ov_dir)
    if ov_path.exists():
        shutil.rmtree(ov_path)
        ov_path.mkdir(parents=True, exist_ok=True)

    fe = get_ext("findings_engine")
    if fe:
        cached = fe._cache.get(project_id)
        if cached is not None:
            fe._cache[project_id] = [
                f for f in cached if f.get("tool") != "openvas"
            ]

    _openvas_update_ai(project_id, project, "pending",
                       "Purged — ready for new scan")

    socketio = get_ext("socketio")
    if socketio:
        from services.utils import project_room as _room
        socketio.emit("openvas_purged", {}, room=_room(project_id))

    return jsonify({"ok": True})


@openvas_bp.route("/api/openvas/console/<project_id>")
def openvas_console(project_id):
    project = require_project(project_id)
    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        return jsonify({"lines": [], "status": "no_data"})
    od = Path(ov_dir)
    xml_file = od / "openvas_results.xml"
    findings_file = od / "openvas_findings.json"
    lines = []
    if xml_file.exists():
        size = xml_file.stat().st_size
        mtime = datetime.datetime.fromtimestamp(
            xml_file.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
        lines.append({"text": f"OpenVAS file: {xml_file.name}  ({size:,} bytes)",
                       "level": "info"})
        lines.append({"text": f"Imported: {mtime}", "level": "info"})
    if findings_file.exists():
        try:
            with open(findings_file) as f:
                data = json.load(f)
            items = data if isinstance(data, list) else data.get("findings", [])
            risk_counts = {}
            for fi in items:
                r = (fi.get("risk") or "INFO").upper()
                risk_counts[r] = risk_counts.get(r, 0) + 1
            lines.append({"text": f"Total findings: {len(items)}", "level": "info"})
            for r in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                c = risk_counts.get(r, 0)
                if c:
                    lines.append({"text": f"  {r}: {c}", "level": "info"})
            lines.append({"text": "", "level": "info"})
            for fi in items[:50]:
                risk = (fi.get("risk") or "INFO").upper()
                title = fi.get("title", "Unknown")
                ip = fi.get("ip", "")
                port = fi.get("port", "")
                tag = f"[{risk}]".ljust(11)
                loc = f"{ip}:{port}" if port else ip
                lines.append({"text": f"{tag} {title}  ({loc})",
                               "level": "error" if risk in ("CRITICAL", "HIGH")
                                        else "warn" if risk == "MEDIUM" else "info"})
            if len(items) > 50:
                lines.append({"text": f"... and {len(items) - 50} more findings",
                               "level": "info"})
        except (json.JSONDecodeError, OSError):
            lines.append({"text": "Failed to parse openvas_findings.json",
                           "level": "error"})
    elif xml_file.exists():
        lines.append({"text": "OpenVAS XML present but findings not yet parsed.",
                       "level": "warn"})
    if not lines:
        return jsonify({"lines": [], "status": "no_data"})
    return jsonify({"lines": lines, "status": "complete"})


# ── API-connect import flow (credentials in modal) ──────────────


@openvas_bp.route("/api/openvas/api-connect", methods=["POST"])
def openvas_api_connect():
    from services.openvas_client import OpenVASClient

    body = request.get_json(silent=True) or {}
    socket_path = (body.get("socket_path") or body.get("gvm_socket_path") or "").strip() or None
    host = (body.get("host") or body.get("gvm_host") or "").strip() or None
    port = int(body.get("port") or body.get("gvm_port") or GVM_DEFAULT_PORT)
    username = (body.get("username") or body.get("gvm_username") or "").strip()
    password = (body.get("password") or body.get("gvm_password") or "").strip()

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    try:
        if host:
            client = OpenVASClient(
                host=host, port=port,
                username=username, password=password,
            )
        else:
            client = OpenVASClient(
                socket_path=socket_path,
                username=username, password=password,
            )
    except Exception as exc:
        return jsonify({"error": f"Failed to initialize client: {exc}"}), 502

    result = client.test_connection()
    if not result.get("ok"):
        try:
            client.close()
        except Exception:
            pass
        return jsonify({"error": result.get("message", "Connection failed")}), 502

    tasks = []
    STATUS_MAP = {
        "done": "Completed", "running": "Running",
        "requested": "Requested", "queued": "Queued",
        "stopped": "Stopped", "stop requested": "Stop Requested",
        "new": "New", "interrupted": "Interrupted",
    }
    try:
        client._ensure_connected()
        resp = client._gmp.get_tasks()
        for task_el in resp.findall("task"):
            task_id = task_el.get("id", "")
            name_el = task_el.find("name")
            name = name_el.text.strip() if name_el is not None and name_el.text else ""
            status_el = task_el.find("status")
            status_raw = status_el.text.strip().lower() if status_el is not None and status_el.text else "unknown"

            report_id = ""
            last_report = task_el.find("last_report")
            if last_report is not None:
                rpt = last_report.find("report")
                if rpt is not None:
                    report_id = rpt.get("id", "")

            tasks.append({
                "id": task_id,
                "name": name or "—",
                "status": STATUS_MAP.get(status_raw, status_raw.title()),
                "can_import": status_raw == "done",
                "report_id": report_id,
            })
    except Exception as exc:
        try:
            client.close()
        except Exception:
            pass
        return jsonify({"error": f"Failed to list tasks: {exc}"}), 502

    session_data = {
        "client": client,
        "socket_path": socket_path,
        "host": host,
        "port": port,
        "username": username,
        "version": result.get("version", ""),
    }
    session_ref = _store_openvas_session(session_data)

    return jsonify({
        "tasks": tasks,
        "_session_ref": session_ref,
        "version": result.get("version", ""),
    })


@openvas_bp.route("/api/openvas/api-import/<project_id>", methods=["POST"])
def openvas_api_import(project_id):
    from services.openvas_client import OpenVASClient

    project = require_project(project_id)

    body = request.get_json(silent=True) or {}
    task_id = body.get("task_id")
    report_id = body.get("report_id", "")
    session_ref = body.get("session_ref", "") or body.get("_session_ref", "")
    min_qod = int(body.get("min_qod", 70))

    if not task_id or not session_ref:
        return jsonify({"error": "task_id and session_ref required"}), 400

    session_data = _get_openvas_session(session_ref)
    if not session_data:
        return jsonify({"error": "OpenVAS session expired — reconnect"}), 401

    client = session_data.get("client")
    if not client:
        socket_path = session_data.get("socket_path")
        host = session_data.get("host")
        port = session_data.get("port", GVM_DEFAULT_PORT)
        username = session_data.get("username", "")
        try:
            if host:
                client = OpenVASClient(host=host, port=port, username=username, password="")
            else:
                client = OpenVASClient(socket_path=socket_path, username=username, password="")
        except Exception as exc:
            return jsonify({"error": f"Failed to reconnect: {exc}"}), 502

    try:
        client._ensure_connected()

        if not report_id:
            info = client.get_task_status(task_id)
            report_id = info.get("report_id", "")
            status = (info.get("status") or "").lower()
            if status not in ("done", "stopped", "stop requested"):
                return jsonify({
                    "error": "Task is not finished (status: %s)" % info.get("status", "unknown"),
                    "status": info.get("status", "unknown"),
                }), 400

        if not report_id:
            return jsonify({"error": "No report available for this task"}), 400

        xml_str = client.get_report_xml(report_id, min_qod=min_qod)
        if not xml_str:
            return jsonify({"error": "Failed to retrieve report XML"}), 502
    except Exception as exc:
        log.error("OpenVAS api-import report retrieval failed: %s", exc)
        return jsonify({"error": "Internal error"}), 502

    tmp_xml = tempfile.NamedTemporaryFile(suffix=".xml", delete=False)
    tmp_xml.write(xml_str.encode("utf-8"))
    tmp_xml.close()

    if not body.get("force"):
        openvas_hosts = _extract_hosts_from_xml(tmp_xml.name)
        scope_ips = _get_scope_ips(project_id)
        if scope_ips:
            out_of_scope = sorted(openvas_hosts - scope_ips)
            if out_of_scope:
                try:
                    os.unlink(tmp_xml.name)
                except Exception:
                    pass
                return jsonify({
                    "scope_warning": True,
                    "out_of_scope": out_of_scope,
                    "in_scope": sorted(openvas_hosts & scope_ips),
                    "total_hosts": len(openvas_hosts),
                })

    ov_dir = _openvas_dir(project_id)
    if not ov_dir:
        ov_dir = project.get("project_dir", "/tmp")
    ov_path = Path(ov_dir)
    ov_path.mkdir(parents=True, exist_ok=True)
    xml_file = ov_path / "openvas_results.xml"

    shutil.move(tmp_xml.name, str(xml_file))

    findings = _parse_openvas_xml(xml_file, ov_path, project_id)
    _register_openvas_tool(project_id, ov_path)
    _openvas_ingest_live(project_id, findings, project)
    _openvas_update_ai(project_id, project, "complete",
                       f"Imported from API — {len(findings)} findings")

    socketio = get_ext("socketio")
    if socketio:
        from services.utils import project_room as _room
        socketio.emit("openvas_done",
                      {"status": "ok", "mode": "import",
                       "finding_count": len(findings)},
                      room=_room(project_id))

    return jsonify({"ok": True, "finding_count": len(findings)})
