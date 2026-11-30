"""OpenVAS/GVM client — GMP lifecycle management for Crucible v2.0.

Uses the Greenbone Management Protocol (GMP) via python-gvm to manage
OpenVAS scans.  Supports both Unix socket and TLS connections.

Lifecycle: Configure → Create Target → Create Task → Start → Poll → Get Report → Parse
"""

import base64
import datetime
import json
import logging
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

log = logging.getLogger("crucible.openvas")

try:
    from gvm.connections import UnixSocketConnection, TLSConnection
    from gvm.protocols.gmp import Gmp
    from gvm.transforms import EtreeTransform
    from gvm.errors import GvmError
    _HAS_GVM = True
except ImportError:
    _HAS_GVM = False
    GvmError = Exception

# ── Well-known GVM UUIDs ──────────────────────────────────────────────
SCAN_CONFIG_FULL_FAST = "daba56c8-73ec-11df-a475-002264764cea"
SCAN_CONFIG_FULL_FAST_ULT = "698f691e-7489-11df-9d8c-002264764cea"
SCAN_CONFIG_FULL_DEEP = "708f25c4-7489-11df-8094-002264764cea"
SCAN_CONFIG_FULL_DEEP_ULT = "74db13d6-7489-11df-91b9-002264764cea"
DEFAULT_SCANNER_ID = "08b69003-5fc2-4037-a479-93b440211c73"
REPORT_FORMAT_XML = "a994b278-1f62-11e1-96ac-406186ea4fc5"
REPORT_FORMAT_CSV = "c1645568-627a-11e3-a660-406186ea4fc5"

DEFAULT_SOCKET_PATHS = [
    "/run/gvmd/gvmd.sock",
    "/var/run/gvmd/gvmd.sock",
    "/var/run/gvm/gvmd.sock",
    "/tmp/gvm/gvmd.sock",
]

# ── Severity mapping (CVSS float → pr0t31n risk) ─────────────────────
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


def _find_socket():
    for p in DEFAULT_SOCKET_PATHS:
        if Path(p).exists():
            return p
    return DEFAULT_SOCKET_PATHS[0]


class OpenVASClient:
    """GMP client for OpenVAS/GVM scan lifecycle management.

    Lifecycle: Connect → Authenticate → Create Target → Create Task →
               Start Task → Poll Status → Get Report → Parse → Cleanup
    """

    def __init__(self, socket_path=None, host=None, port=9390,
                 username="", password="", timeout=30):
        if not _HAS_GVM:
            raise ImportError(
                "python-gvm is required for OpenVAS integration. "
                "Install with: pip install python-gvm"
            )
        self._socket_path = socket_path
        self._host = host
        self._port = port
        self._username = username
        self._password = password
        self._timeout = timeout
        self._gmp = None
        self._connection = None
        self._authenticated = False
        self._gvm_version = ""

    @classmethod
    def from_settings(cls, settings):
        """Create client from Crucible adapter settings dict."""
        conn_mode = (settings.get("gvm_connection_mode") or "socket").lower()
        socket_path = (settings.get("gvm_socket_path") or "").strip() or None
        host = (settings.get("gvm_host") or "").strip() or None
        port = int(settings.get("gvm_port") or 9390)
        username = (settings.get("gvm_username") or "").strip()
        password = (settings.get("gvm_password") or "").strip()
        timeout = int(settings.get("gvm_timeout") or 30)

        if conn_mode == "tls" and host:
            return cls(host=host, port=port, username=username,
                       password=password, timeout=timeout)
        return cls(socket_path=socket_path, username=username,
                   password=password, timeout=timeout)

    # ── Connection lifecycle ──────────────────────────────────────

    def _connect(self):
        if self._gmp is not None:
            return
        transform = EtreeTransform()
        if self._host:
            self._connection = TLSConnection(
                hostname=self._host, port=self._port, timeout=self._timeout)
        else:
            sock = self._socket_path or _find_socket()
            self._connection = UnixSocketConnection(
                path=sock, timeout=self._timeout)
        self._gmp = Gmp(connection=self._connection, transform=transform)
        self._gmp.connect()

    def _ensure_connected(self):
        if self._gmp is None:
            self._connect()
        if not self._authenticated:
            self.authenticate()

    def close(self):
        if self._gmp is not None:
            try:
                self._gmp.disconnect()
            except Exception:
                pass
            self._gmp = None
            self._connection = None
            self._authenticated = False

    def __enter__(self):
        self._connect()
        self.authenticate()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    # ── Authentication ────────────────────────────────────────────

    def authenticate(self):
        if self._authenticated:
            return True
        if self._gmp is None:
            self._connect()
        try:
            resp = self._gmp.authenticate(self._username, self._password)
            status = resp.get("status", "")
            if status and status.startswith("2"):
                self._authenticated = True
                log.info("GMP authentication successful for user %s",
                         self._username)
                return True
            log.warning("GMP authentication failed: status=%s", status)
            return False
        except GvmError as e:
            log.error("GMP authentication error: %s", e)
            return False
        except Exception as e:
            log.error("GMP connection error during auth: %s", e)
            return False

    # ── Connection test ───────────────────────────────────────────

    def test_connection(self):
        try:
            if self._gmp is None:
                self._connect()
            resp = self._gmp.get_version()
            version = ""
            if hasattr(resp, 'find'):
                ver_el = resp.find("version")
                if ver_el is not None and ver_el.text:
                    version = ver_el.text.strip()
            self._gvm_version = version

            if not self._authenticated:
                auth_ok = self.authenticate()
                if not auth_ok:
                    return {
                        "ok": False,
                        "message": "Connected to GVM but authentication failed",
                        "version": version,
                        "protocol": "GMP",
                    }
            return {
                "ok": True,
                "message": f"Connected. GVM version: {version}",
                "version": version,
                "protocol": "GMP",
            }
        except OSError as e:
            path_or_host = self._host or self._socket_path or _find_socket()
            return {
                "ok": False,
                "message": f"Cannot connect to GVM at {path_or_host}: {e}",
                "version": "",
                "protocol": "GMP",
            }
        except Exception as e:
            return {
                "ok": False,
                "message": f"GVM connection error: {e}",
                "version": "",
                "protocol": "GMP",
            }

    # ── Server info ───────────────────────────────────────────────

    def server_properties(self):
        self._ensure_connected()
        try:
            resp = self._gmp.get_version()
            version = ""
            if hasattr(resp, 'find'):
                ver_el = resp.find("version")
                if ver_el is not None and ver_el.text:
                    version = ver_el.text.strip()
            return {
                "version": version,
                "protocol": "GMP",
                "backend": "OpenVAS / Greenbone Vulnerability Manager",
            }
        except Exception as e:
            log.error("Failed to get GVM version: %s", e)
            return {"version": "unknown", "protocol": "GMP", "error": str(e)}

    # ── Scan configs (replaces Nessus templates/policies) ─────────

    def list_scan_configs(self):
        self._ensure_connected()
        try:
            resp = self._gmp.get_scan_configs()
            configs = []
            for cfg in resp.findall("config"):
                cfg_id = cfg.get("id", "")
                name_el = cfg.find("name")
                name = name_el.text.strip() if name_el is not None and name_el.text else ""
                comment_el = cfg.find("comment")
                comment = comment_el.text.strip() if comment_el is not None and comment_el.text else ""
                configs.append({
                    "id": cfg_id,
                    "name": name,
                    "comment": comment,
                })
            return configs
        except Exception as e:
            log.error("Failed to list scan configs: %s", e)
            return []

    # ── Scanners ──────────────────────────────────────────────────

    def list_scanners(self):
        self._ensure_connected()
        try:
            resp = self._gmp.get_scanners()
            scanners = []
            for sc in resp.findall("scanner"):
                sc_id = sc.get("id", "")
                name_el = sc.find("name")
                name = name_el.text.strip() if name_el is not None and name_el.text else ""
                host_el = sc.find("host")
                host = host_el.text.strip() if host_el is not None and host_el.text else ""
                scanners.append({
                    "id": sc_id,
                    "name": name,
                    "host": host,
                })
            return scanners
        except Exception as e:
            log.error("Failed to list scanners: %s", e)
            return []

    # ── Targets ───────────────────────────────────────────────────

    def list_targets(self):
        self._ensure_connected()
        try:
            resp = self._gmp.get_targets()
            targets = []
            for tgt in resp.findall("target"):
                tgt_id = tgt.get("id", "")
                name_el = tgt.find("name")
                name = name_el.text.strip() if name_el is not None and name_el.text else ""
                hosts_el = tgt.find("hosts")
                hosts = hosts_el.text.strip() if hosts_el is not None and hosts_el.text else ""
                targets.append({
                    "id": tgt_id,
                    "name": name,
                    "hosts": hosts,
                })
            return targets
        except Exception as e:
            log.error("Failed to list targets: %s", e)
            return []

    def create_target(self, name, hosts, exclude_hosts=None):
        self._ensure_connected()
        host_str = hosts if isinstance(hosts, str) else ",".join(hosts)
        kwargs = {"name": name, "hosts": [host_str]}
        if exclude_hosts:
            excl = exclude_hosts if isinstance(exclude_hosts, str) else ",".join(exclude_hosts)
            if excl.strip():
                kwargs["exclude_hosts"] = [excl]
        try:
            resp = self._gmp.create_target(**kwargs)
            target_id = resp.get("id", "")
            if not target_id:
                status_text = resp.get("status_text", "")
                log.error("create_target failed: %s", status_text)
                return ""
            log.info("Created GVM target %s: %s", target_id, name)
            return target_id
        except Exception as e:
            log.error("Failed to create target: %s", e)
            return ""

    def delete_target(self, target_id):
        self._ensure_connected()
        try:
            self._gmp.delete_target(target_id)
            return True
        except Exception as e:
            log.warning("Failed to delete target %s: %s", target_id, e)
            return False

    # ── Tasks ─────────────────────────────────────────────────────

    def create_task(self, name, config_id=None, target_id="",
                    scanner_id=None):
        self._ensure_connected()
        config_id = config_id or SCAN_CONFIG_FULL_FAST
        scanner_id = scanner_id or DEFAULT_SCANNER_ID
        try:
            resp = self._gmp.create_task(
                name=name,
                config_id=config_id,
                target_id=target_id,
                scanner_id=scanner_id,
            )
            task_id = resp.get("id", "")
            if not task_id:
                status_text = resp.get("status_text", "")
                log.error("create_task failed: %s", status_text)
                return ""
            log.info("Created GVM task %s: %s", task_id, name)
            return task_id
        except Exception as e:
            log.error("Failed to create task: %s", e)
            return ""

    def start_task(self, task_id):
        self._ensure_connected()
        try:
            resp = self._gmp.start_task(task_id)
            report_id = ""
            report_el = resp.find("report_id")
            if report_el is not None and report_el.text:
                report_id = report_el.text.strip()
            if not report_id:
                report_id = resp.get("id", "")
            log.info("Started task %s — report %s", task_id, report_id)
            return report_id
        except Exception as e:
            log.error("Failed to start task %s: %s", task_id, e)
            return ""

    def stop_task(self, task_id):
        self._ensure_connected()
        try:
            self._gmp.stop_task(task_id)
            log.info("Stopped task %s", task_id)
            return True
        except Exception as e:
            log.warning("Failed to stop task %s: %s", task_id, e)
            return False

    def delete_task(self, task_id):
        self._ensure_connected()
        try:
            self._gmp.delete_task(task_id)
            log.info("Deleted task %s", task_id)
            return True
        except Exception as e:
            log.warning("Failed to delete task %s: %s", task_id, e)
            return False

    def get_task_status(self, task_id):
        self._ensure_connected()
        try:
            resp = self._gmp.get_task(task_id)
            task_el = resp.find("task") if resp.tag != "task" else resp
            if task_el is None:
                task_el = resp

            status = ""
            progress = -1
            report_id = ""

            status_el = task_el.find("status")
            if status_el is not None and status_el.text:
                status = status_el.text.strip()

            progress_el = task_el.find("progress")
            if progress_el is not None and progress_el.text:
                try:
                    progress = int(progress_el.text.strip())
                except (ValueError, TypeError):
                    pass

            last_report = task_el.find("last_report")
            if last_report is not None:
                rpt = last_report.find("report")
                if rpt is not None:
                    report_id = rpt.get("id", "")

            current_report = task_el.find("current_report")
            if current_report is not None:
                rpt = current_report.find("report")
                if rpt is not None:
                    cur_id = rpt.get("id", "")
                    if cur_id:
                        report_id = cur_id

            return {
                "status": status,
                "progress": progress,
                "report_id": report_id,
            }
        except Exception as e:
            log.error("Failed to get task status %s: %s", task_id, e)
            return {"status": "error", "progress": -1, "report_id": ""}

    # ── Reports ───────────────────────────────────────────────────

    def get_report(self, report_id, min_qod=70):
        self._ensure_connected()
        try:
            filter_str = f"min_qod={min_qod} levels=hmlg"
            resp = self._gmp.get_report(
                report_id,
                report_format_id=REPORT_FORMAT_XML,
                filter_string=filter_str,
                ignore_pagination=True,
                details=True,
            )
            return resp
        except Exception as e:
            log.error("Failed to get report %s: %s", report_id, e)
            return None

    def get_report_xml(self, report_id, min_qod=70):
        self._ensure_connected()
        try:
            filter_str = f"min_qod={min_qod} levels=hmlg"
            resp = self._gmp.get_report(
                report_id,
                report_format_id=REPORT_FORMAT_XML,
                filter_string=filter_str,
                ignore_pagination=True,
                details=True,
            )
            report_el = resp.find(".//report")
            if report_el is None:
                report_el = resp
            # GMP wraps the XML report in base64 inside <report_format>
            # but with EtreeTransform we get the parsed tree directly.
            # Serialise it back to string.
            return ET.tostring(report_el, encoding="unicode")
        except Exception as e:
            log.error("Failed to get report XML %s: %s", report_id, e)
            return ""

    # ── Full scan lifecycle ───────────────────────────────────────

    def run_scan(self, name, hosts, exclude_hosts=None,
                 config_id=None, scanner_id=None,
                 poll_interval=30, max_wait=7200):
        """Run a complete scan lifecycle: target → task → start → poll → report.

        Returns (report_id, task_id, target_id) on completion, or
        raises on failure/timeout.
        """
        target_id = self.create_target(
            name=f"{name}-targets",
            hosts=hosts,
            exclude_hosts=exclude_hosts,
        )
        if not target_id:
            raise RuntimeError("Failed to create GVM target")

        task_id = self.create_task(
            name=name,
            config_id=config_id,
            target_id=target_id,
            scanner_id=scanner_id,
        )
        if not task_id:
            self.delete_target(target_id)
            raise RuntimeError("Failed to create GVM task")

        report_id = self.start_task(task_id)
        if not report_id:
            self.delete_task(task_id)
            self.delete_target(target_id)
            raise RuntimeError("Failed to start GVM task")

        elapsed = 0
        while elapsed < max_wait:
            time.sleep(poll_interval)
            elapsed += poll_interval
            status_info = self.get_task_status(task_id)
            status = status_info.get("status", "").lower()
            progress = status_info.get("progress", -1)
            log.info("Task %s: status=%s progress=%s%% (elapsed %ds)",
                     task_id, status, progress, elapsed)
            if status == "done":
                final_report = status_info.get("report_id") or report_id
                return final_report, task_id, target_id
            if status in ("stopped", "stop requested"):
                log.warning("Task %s was stopped", task_id)
                final_report = status_info.get("report_id") or report_id
                return final_report, task_id, target_id
            if status in ("error", "internal error"):
                raise RuntimeError(
                    f"GVM task {task_id} failed with status: {status}")

        raise TimeoutError(
            f"GVM task {task_id} did not complete within {max_wait}s")

    # ── Parse OpenVAS XML ─────────────────────────────────────────

    @staticmethod
    def parse_openvas_xml(xml_input):
        """Parse an OpenVAS XML report into a list of finding dicts.

        xml_input can be a file path (str/Path) or an XML string.
        No title normalisation — use parsers/openvas.py for that.

        Severity: CVSS float → NIST NVD ranges:
          9.0+ = CRITICAL, 7.0-8.9 = HIGH, 4.0-6.9 = MEDIUM,
          0.1-3.9 = LOW, 0 = INFO
        """
        if isinstance(xml_input, (str, Path)):
            p = Path(xml_input)
            if p.exists():
                tree = ET.parse(str(p))
                root = tree.getroot()
            else:
                root = ET.fromstring(xml_input)
        elif hasattr(xml_input, 'tag'):
            root = xml_input
        else:
            root = ET.fromstring(str(xml_input))

        findings = []

        results = root.findall(".//results/result")
        if not results:
            results = root.findall(".//result")

        for result in results:
            name_el = result.find("name")
            title = name_el.text.strip() if name_el is not None and name_el.text else "Unknown"

            host_el = result.find("host")
            ip = ""
            hostname = ""
            if host_el is not None:
                ip = (host_el.text or "").strip()
                hn_el = host_el.find("hostname")
                if hn_el is not None and hn_el.text:
                    hostname = hn_el.text.strip()

            port_str = ""
            port_num = 0
            protocol = "tcp"
            port_el = result.find("port")
            if port_el is not None and port_el.text:
                port_str = port_el.text.strip()
                # Format: "443/tcp" or "general/tcp" or "package"
                if "/" in port_str:
                    parts = port_str.split("/", 1)
                    try:
                        port_num = int(parts[0])
                    except (ValueError, TypeError):
                        port_num = 0
                    protocol = parts[1] if len(parts) > 1 else "tcp"

            # Severity (CVSS float)
            severity_val = None
            sev_el = result.find("severity")
            if sev_el is not None and sev_el.text:
                try:
                    severity_val = float(sev_el.text.strip())
                except (ValueError, TypeError):
                    pass

            # Threat string as fallback
            threat_str = ""
            threat_el = result.find("threat")
            if threat_el is not None and threat_el.text:
                threat_str = threat_el.text.strip()

            if severity_val is not None and severity_val > 0:
                risk = _cvss_to_risk(severity_val)
            else:
                risk = _THREAT_MAP.get(threat_str.lower(), "INFO")

            # NVT metadata
            nvt_el = result.find("nvt")
            nvt_oid = ""
            cvss_vector = ""
            cves = []
            description = ""
            solution = ""
            tags_dict = {}
            xrefs = []

            if nvt_el is not None:
                nvt_oid = nvt_el.get("oid", "")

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
                        ref_type = ref.get("type", "")
                        ref_id = ref.get("id", "")
                        if ref_type.lower() == "cve" and ref_id:
                            cves.append(ref_id)
                        elif ref_id:
                            xrefs.append(f"{ref_type}:{ref_id}")

            # Description element (overrides tags summary if present)
            desc_el = result.find("description")
            result_desc = ""
            if desc_el is not None and desc_el.text:
                result_desc = desc_el.text.strip()

            # Solution element
            sol_el = result.find("solution")
            if sol_el is not None and sol_el.text:
                solution = sol_el.text.strip()

            # QoD (Quality of Detection)
            qod_val = None
            qod_el = result.find("qod")
            if qod_el is not None:
                qod_value_el = qod_el.find("value")
                if qod_value_el is not None and qod_value_el.text:
                    try:
                        qod_val = int(qod_value_el.text.strip())
                    except (ValueError, TypeError):
                        pass

            finding = {
                "tool": "openvas",
                "title": title,
                "ip": ip,
                "port": port_num,
                "hostname": hostname,
                "service": f"{port_str}" if port_str else protocol,
                "risk": risk,
                "description": description or result_desc,
                "output": result_desc[:4096] if result_desc else "",
                "remediation": solution,
                "cves": ",".join(cves),
                "cvss_score": severity_val if severity_val and severity_val > 0 else None,
                "cvss_vector": cvss_vector,
                "openvas_nvt_oid": nvt_oid,
                "openvas_nvt_name": title,
                "exploit_details": [],
                "exploitdb": False,
                "metasploit": False,
                "sources": "openvas",
                "affected": f"{ip}:{port_num}" if port_num else ip,
                "command": f"OpenVAS NVT {nvt_oid}" if nvt_oid else "OpenVAS scan",
                "datetime": "",
                "see_also": xrefs,
                "qod": qod_val,
            }

            # Exploit detection from tags
            if tags_dict.get("exploit_available", "").lower() == "true":
                finding["exploitdb"] = True

            findings.append(finding)

        return findings

    @staticmethod
    def save_findings(findings, output_path):
        with open(output_path, "w") as f:
            json.dump(findings, f, indent=2, default=str)
        log.info("Saved %d OpenVAS findings to %s", len(findings), output_path)
