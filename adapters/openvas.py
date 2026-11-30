"""OpenVAS/GVM tool adapter for Crucible v2.0.

OpenVAS is GMP-driven (not subprocess) so build_command returns an empty list.
The actual scan lifecycle is managed by the OpenVASClient helper methods that
talk to the GVM daemon via the Greenbone Management Protocol.
"""

import json
from pathlib import Path

from adapters.base import ToolAdapter
from config import GVM_DEFAULT_SOCKET


class OpenVASAdapter(ToolAdapter):
    tool_id = "openvas"
    tool_name = "OpenVAS"
    tool_key = "OV"
    domain = "vuln"
    script_path = ""  # No script — GMP-driven
    requires_sudo = False
    env_vars = {}
    parallel_group = "any"

    def build_command(self, project, settings, *, resume=False, extra_args=None):
        return []  # GMP-driven, not subprocess

    def default_settings(self):
        return {
            "gvm_connection_mode": "socket",
            "gvm_socket_path": GVM_DEFAULT_SOCKET,
            "gvm_host": "",
            "gvm_port": 9390,
            "gvm_username": "",
            "gvm_password": "",
            "gvm_timeout": 30,
            "scan_name": "",
            "scan_config_id": "",
            "scanner_id": "",
            "targets": "",
            "exclude_targets": "",
            "min_qod": 70,
        }

    def settings_schema(self):
        return {"fields": [
            {"key": "gvm_connection_mode", "label": "Connection Mode",
             "type": "select", "options": ["socket", "tls"]},
            {"key": "gvm_socket_path", "label": "GVM Socket Path",
             "type": "text", "placeholder": "/run/gvmd/gvmd.sock"},
            {"key": "gvm_host", "label": "GVM Host (TLS mode)",
             "type": "text", "placeholder": "gvm.local"},
            {"key": "gvm_port", "label": "GVM Port (TLS mode)",
             "type": "number", "min": 1, "max": 65535},
            {"key": "gvm_username", "label": "GVM Username", "type": "text"},
            {"key": "gvm_password", "label": "GVM Password", "type": "password"},
            {"key": "gvm_timeout", "label": "Connection Timeout (s)",
             "type": "number", "min": 5, "max": 300},
            {"key": "scan_name", "label": "Scan Name", "type": "text"},
            {"key": "scan_config_id", "label": "Scan Config UUID", "type": "text",
             "placeholder": "Full and fast (default)"},
            {"key": "scanner_id", "label": "Scanner UUID", "type": "text",
             "placeholder": "Default OpenVAS scanner"},
            {"key": "targets", "label": "Targets (comma-separated)",
             "type": "textarea"},
            {"key": "exclude_targets", "label": "Exclude Targets",
             "type": "textarea"},
            {"key": "min_qod", "label": "Minimum QoD (%)",
             "type": "number", "min": 0, "max": 100},
        ]}

    def load_findings(self, project_dir, tool_output_dir):
        td = Path(tool_output_dir)
        fp = td / "openvas_findings.json"
        if not fp.exists():
            fp = td / "findings.json"
        if not fp.exists():
            fp = td / "openvas_export.json"
        if not fp.exists():
            return []
        with open(fp) as f:
            data = json.load(f)
        findings = data if isinstance(data, list) else data.get("findings", [])
        for finding in findings:
            finding.setdefault("tool", "openvas")
        return findings

    def supports_test_connection(self):
        return True

    def test_connection_script(self):
        return None  # Connection test is handled inline via the GMP client
