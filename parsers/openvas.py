"""Crucible v2 — OpenVAS/GVM XML import parser.

Mirrors the Nessus parser architecture: title normalisation, field mapping,
XML parsing.  OpenVAS XML uses <report> → <results> → <result> with NVT
metadata in pipe-delimited tags.
"""

import csv
import datetime
import io
import json
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path

from parsers.base import BaseParser

# ── Title normalisation map ─────────────────────────────────────────────────
# Maps OpenVAS NVT names to the same canonical pr0t31n titles that the Nessus
# parser maps to.  This ensures dedup/merge works correctly when both scanners
# report the same finding.
_OPENVAS_TITLE_MAP = {
    # ── SSL/TLS Certificates ──
    "SSL/TLS: Certificate Signed Using A Weak Signature Algorithm":
        "SSL/TLS Certificate: Weak Signature Algorithm",
    "SSL/TLS: Certificate Signed Using Weak Signature Algorithm":
        "SSL/TLS Certificate: Weak Signature Algorithm",
    "SSL/TLS: Certificate Not Trusted":
        "SSL/TLS Certificate: Untrusted",
    "SSL/TLS: Certificate Untrusted":
        "SSL/TLS Certificate: Untrusted",
    "SSL/TLS: Server Certificate / Certificate in Chain with RSA Key with less than 2048 bits":
        "SSL/TLS Certificate: Short Key Length",
    "SSL/TLS: Certificate Expired":
        "SSL/TLS Certificate: Expired",
    "SSL/TLS: Certificate Expiry":
        "SSL/TLS Certificate: Expired",
    "SSL/TLS: Hostname discovery from certificate":
        "SSL/TLS Certificate: Hostname Mismatch",
    "SSL/TLS: Diffie-Hellman Key Exchange Insufficient DH Group Strength Vulnerability":
        "SSL/TLS Vulnerability: LOGJAM",
    "SSL/TLS: Report Weak Cipher Suites":
        "SSL/TLS Ciphers: Weak Cipher Suites",
    "SSL/TLS: Report Medium Cipher Suites":
        "SSL/TLS Ciphers: Weak Cipher Suites",
    "SSL/TLS: RSA Temporary Key Handling 'FREAK' Vulnerability":
        "SSL/TLS Vulnerability: FREAK",
    "SSL/TLS: OpenSSL CCS Injection Vulnerability":
        "SSL/TLS Vulnerability: CCS Injection (CVE-2014-0224)",
    "SSL/TLS: Deprecated TLSv1.0 and TLSv1.1 Protocol Detection":
        "Deprecated Protocol Enabled: TLSv1.0",
    "SSL/TLS: Deprecated SSLv2 and SSLv3 Protocol Detection":
        "Deprecated Protocol Enabled: SSLv2/SSLv3",
    "SSL/TLS: SSLv3 Protocol CBC Cipher Suites Information Disclosure Vulnerability (POODLE)":
        "SSL/TLS Vulnerability: POODLE",
    "SSL/TLS: POODLE SSLv3 Protocol CBC Cipher Suites Information Disclosure Vulnerability":
        "SSL/TLS Vulnerability: POODLE",
    "SSL/TLS: 'DROWN' Vulnerability":
        "SSL/TLS Vulnerability: DROWN",
    "SSL/TLS: DROWN Attack Vulnerability":
        "SSL/TLS Vulnerability: DROWN",
    "SSL/TLS: 64-bit Block Cipher SWEET32 Vulnerability":
        "SSL/TLS Vulnerability: SWEET32",
    "SSL/TLS: SWEET32 Birthday Attack Vulnerability":
        "SSL/TLS Vulnerability: SWEET32",
    "SSL/TLS: Report Null Cipher Suites":
        "SSL/TLS Ciphers: Null Cipher Suites",
    "SSL/TLS: Report Anonymous Cipher Suites":
        "SSL/TLS Ciphers: Anonymous Cipher Suites",
    "SSL/TLS: RC4 Cipher Suites Supported (Bar Mitzvah)":
        "SSL/TLS Ciphers: Obsolete Cipher — RC4",
    "SSL/TLS: Report Export Cipher Suites":
        "SSL/TLS Ciphers: Export Grade Cipher Suites",
    "SSL/TLS: Self-Signed Certificate":
        "SSL/TLS Certificate: Self-Signed",
    "SSL/TLS: Certificate is self signed":
        "SSL/TLS Certificate: Self-Signed",
    "SSL/TLS: Renegotiation DoS Vulnerability":
        "SSL/TLS Vulnerability: Insecure Renegotiation",
    "SSL/TLS: Client Initiated Renegotiation DoS Vulnerability":
        "SSL/TLS Vulnerability: Insecure Renegotiation",
    "SSL/TLS: Heartbleed Information Disclosure Vulnerability":
        "SSL/TLS Vulnerability: Heartbleed (CVE-2014-0160)",
    "SSL/TLS: Padding Oracle on Downgraded Legacy Encryption (POODLE) Vulnerability":
        "SSL/TLS Vulnerability: POODLE",

    # ── HTTP Security Headers ──
    "HTTP Security Headers Detection":
        "Missing Security Header: Content-Security-Policy",
    "Missing HTTP Strict Transport Security Header":
        "Missing Security Header: Strict-Transport-Security",
    "HTTP Strict Transport Security (HSTS) Missing":
        "Missing Security Header: Strict-Transport-Security",
    "HSTS Missing From HTTPS Server":
        "Missing Security Header: Strict-Transport-Security",
    "Missing X-Frame-Options Header":
        "Missing Security Header: X-Frame-Options",
    "X-Frame-Options Header Missing":
        "Missing Security Header: X-Frame-Options",
    "Missing X-Content-Type-Options Header":
        "Missing Security Header: X-Content-Type-Options",
    "X-Content-Type-Options Header Missing":
        "Missing Security Header: X-Content-Type-Options",
    "Missing Content-Security-Policy Header":
        "Missing Security Header: Content-Security-Policy",
    "HTTP Missing 'Referrer-Policy' Header":
        "Missing Security Header: Referrer-Policy",
    "HTTP Missing 'Permissions-Policy' Header":
        "Missing Security Header: Permissions-Policy",
    "HTTP Missing 'X-Permitted-Cross-Domain-Policies' Header":
        "Missing Security Header: X-Permitted-Cross-Domain-Policies",
    "Clickjacking: X-Frame-Options header missing":
        "Missing Security Header: X-Frame-Options",

    # ── SSH ──
    "SSH Weak Encryption Algorithms Supported":
        "SSH: Weak Encryption Algorithms",
    "SSH Server CBC Mode Ciphers Enabled":
        "SSH: Weak Encryption Algorithms",
    "SSH Weak MAC Algorithms Supported":
        "SSH: Weak MAC Algorithms",
    "SSH Weak Key Exchange (KEX) Algorithm(s) Supported":
        "SSH: Weak Key Exchange Algorithms",
    "SSH Protocol Version 1 Supported":
        "Deprecated Protocol Enabled: SSHv1",
    "SSH Protocol Version 1 Session Key Retrieval":
        "Deprecated Protocol Enabled: SSHv1",
    "SSH: Terrapin Attack (CVE-2023-48795)":
        "SSH: Terrapin Attack (CVE-2023-48795)",
    "SSH: Prefix Truncation Attack (Terrapin)":
        "SSH: Terrapin Attack (CVE-2023-48795)",
    "SSH Server Supports Password Authentication":
        "SSH: Password Authentication Enabled",
    "SSH Protocol Algorithms Supported":
        "Discovery: SSH Service",

    # ── SMB ──
    "SMB Signing not required":
        "SMB: Signing Not Required",
    "SMB Signing Disabled":
        "SMB: Signing Not Required",
    "Microsoft SMB Signing Disabled":
        "SMB: Signing Not Required",
    "SMB: EternalBlue MS17-010":
        "SMB: EternalBlue (MS17-010)",
    "Microsoft Windows SMB Server Multiple Vulnerabilities (4013389)":
        "SMB: EternalBlue (MS17-010)",
    "MS17-010: Security Update for Microsoft Windows SMB Server":
        "SMB: EternalBlue (MS17-010)",
    "SMBv1 enabled":
        "Deprecated Protocol Enabled: SMBv1",
    "SMB/CIFS Server Detection":
        "Discovery: SMB Service",
    "Microsoft Windows SMBv1 Detection":
        "Deprecated Protocol Enabled: SMBv1",
    "SMB: Null Session Authentication":
        "SMB: Null Session Allowed",
    "Microsoft Windows SMB NULL Session Authentication":
        "SMB: Null Session Allowed",

    # ── LDAP ──
    "LDAP Service Detection":
        "Discovery: LDAP Service",
    "LDAP: Anonymous Bind":
        "LDAP: Anonymous Bind",
    "LDAP NULL BASE Search Access":
        "LDAP: Anonymous Bind",
    "LDAP Server Allows Cleartext Authentication":
        "LDAP: Cleartext Authentication Permitted",
    "LDAP: Signing Not Required":
        "LDAP: Signing Not Required",

    # ── RPC / NFS ──
    "RPC portmapper Service Detection (TCP)":
        "RPC: Portmapper Exposed",
    "RPC portmapper":
        "RPC: Portmapper Exposed",
    "NFS Exported Share Information Disclosure":
        "NFS: Exported Shares",
    "NFS Export Detection":
        "NFS: Exported Shares",

    # ── NTP ──
    "NTP Server Detection":
        "Discovery: NTP Service",
    "NTP monlist Command Enabled":
        "NTP: Monlist Amplification (CVE-2013-5211)",
    "NTP: 'monlist' Command Enabled":
        "NTP: Monlist Amplification (CVE-2013-5211)",
    "NTP Mode 6 Queries Enabled":
        "NTP: Mode 6 Queries Enabled",
    "NTP: Readable Variables via 'readvar'":
        "NTP: Mode 6 Queries Enabled",

    # ── DNS ──
    "DNS Server Detection":
        "Discovery: DNS Service",
    "DNS Server Cache Poisoning Vulnerability":
        "DNS: Cache Poisoning",
    "DNS Server Recursive Query Cache Poisoning Weakness":
        "DNS: Cache Poisoning",
    "DNS Server Zone Transfer Information Disclosure (AXFR)":
        "DNS: Zone Transfer Allowed (AXFR)",
    "DNS Server Allows Zone Transfer":
        "DNS: Zone Transfer Allowed (AXFR)",
    "DNS Server recursive query support":
        "DNS: Open Resolver",

    # ── SNMP ──
    "SNMP Agent Detection":
        "Discovery: SNMP Service",
    "SNMP Agent Default Community Name (public)":
        "SNMP: Default Community String",
    "SNMP: Default Community Names":
        "SNMP: Default Community String",
    "SNMP Agent Default Community Name (private)":
        "SNMP: Default Community String",
    "SNMP v1/v2c Detection":
        "Deprecated Protocol Enabled: SNMPv1/v2c",

    # ── FTP ──
    "FTP Server Detection":
        "Discovery: FTP Service",
    "FTP Unencrypted Cleartext Login":
        "FTP: Cleartext Authentication",
    "Anonymous FTP Login Reporting":
        "FTP: Anonymous Login Allowed",
    "FTP Anonymous Login Detection":
        "FTP: Anonymous Login Allowed",

    # ── Telnet ──
    "Telnet Server Detection":
        "Discovery: Telnet Service",
    "Telnet Unencrypted Cleartext Login":
        "Telnet: Cleartext Authentication",
    "Unencrypted Telnet Server":
        "Telnet: Cleartext Authentication",

    # ── Web Application ──
    "HTTP Server Type and Version":
        "Discovery: Web Server",
    "Web Server Allows Password Auto-Completion":
        "Web Application: Autocomplete Enabled on Password Field",
    "Web Server Directory Listing":
        "Web Application: Directory Listing Enabled",
    "HTTP Server / Web Application verbose error messages":
        "Web Application: Verbose Error Messages",
    "CGI Scanning Consolidation":
        "Discovery: Web Application CGI",
    "HTTP Methods Allowed (Dangerous)":
        "Web Application: Dangerous HTTP Methods Enabled",
    "HTTP TRACE / TRACK Methods Allowed":
        "Web Application: TRACE Method Enabled",
    "HTTP: Cross-Site Request Forgery (CSRF)":
        "Web Application: Cross-Site Request Forgery (CSRF)",
    "HTTP: Cross-Site Scripting (XSS)":
        "Web Application: Cross-Site Scripting (XSS)",
    "HTTP: SQL Injection":
        "Web Application: SQL Injection",
    "phpinfo() output accessible":
        "Web Application: PHP Info Disclosure",
    "phpinfo accessible":
        "Web Application: PHP Info Disclosure",

    # ── OS / Product End of Life ──
    "OS End Of Life Detection":
        "End of Life: Operating System",
    "OS End of Life (EOL) Detection":
        "End of Life: Operating System",
    "End of Life Detection":
        "End of Life: Operating System",
    "Microsoft Windows Server 2008 End Of Life":
        "End of Life: Windows Server 2008",
    "Microsoft Windows Server 2003 End Of Life":
        "End of Life: Windows Server 2003",
    "Microsoft SQL Server End Of Life Detection":
        "End of Life: Microsoft SQL Server",
    "Apache HTTP Server End of Life Detection":
        "End of Life: Apache HTTP Server",
    "PHP End of Life (EOL) Detection":
        "End of Life: PHP",
    "OpenSSL End of Life Detection":
        "End of Life: OpenSSL",

    # ── Information Disclosure ──
    "HTTP: Internal IP Address Disclosure":
        "Information Disclosure: Internal IP in HTTP Response",
    "Web Server HTTP Header Internal IP Disclosure":
        "Information Disclosure: Internal IP in HTTP Response",
    "ICMP Timestamp Reply Information Disclosure":
        "Information Disclosure: ICMP Timestamp Reply",
    "TCP timestamps":
        "Information Disclosure: TCP Timestamps",
    "TCP/IP: Timestamps Supported":
        "Information Disclosure: TCP Timestamps",
    "SMTP Server Banner Information Disclosure":
        "Information Disclosure: SMTP Banner",
    "Device Type Detection":
        "Discovery: Device Type",

    # ── Database ──
    "MySQL / MariaDB Server Detection":
        "Discovery: MySQL/MariaDB Service",
    "MySQL Server Detection":
        "Discovery: MySQL/MariaDB Service",
    "PostgreSQL Server Detection":
        "Discovery: PostgreSQL Service",
    "Microsoft SQL Server (MSSQL) Detection":
        "Discovery: MSSQL Service",
    "Oracle Database Server Detection":
        "Discovery: Oracle Database Service",
    "MongoDB Server Detection":
        "Discovery: MongoDB Service",
    "Redis Server Detection":
        "Discovery: Redis Service",

    # ── Default Credentials ──
    "HTTP Brute Force Logins With Default Credentials":
        "Default Credentials: Web Application",
    "SSH Brute Force Logins With Default Credentials Reporting":
        "Default Credentials: SSH",
    "FTP Brute Force Logins With Default Credentials Reporting":
        "Default Credentials: FTP",

    # ── IPMI ──
    "IPMI Cipher Zero Authentication Bypass":
        "IPMI: Cipher Zero Authentication Bypass",
    "IPMI: Hash Disclosure via RAKP Protocol":
        "IPMI: RAKP Hash Disclosure",
    "IPMI v2.0 Password Hash Disclosure":
        "IPMI: RAKP Hash Disclosure",
}
_OPENVAS_TITLE_MAP_LOWER = {k.lower(): v for k, v in _OPENVAS_TITLE_MAP.items()}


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


def _normalize_title(title):
    mapped = _OPENVAS_TITLE_MAP_LOWER.get((title or "").strip().lower())
    return mapped if mapped else title


class OpenVASParser(BaseParser):
    TOOL_ID = "openvas"
    TOOL_NAME = "OpenVAS"
    SUPPORTED_FORMATS = ["xml"]

    def parse(self):
        yield from self._parse_xml()

    def extract_targets(self):
        targets = set()
        try:
            tree = ET.parse(str(self.file_path))
            root = tree.getroot()
            for result in root.iter("result"):
                host_el = result.find("host")
                if host_el is not None and host_el.text:
                    targets.add(host_el.text.strip())
                    hn_el = host_el.find("hostname")
                    if hn_el is not None and hn_el.text:
                        targets.add(hn_el.text.strip())
        except Exception:
            pass
        return targets

    def _parse_xml(self):
        self.emit("log", f"Parsing OpenVAS XML: {self.file_path.name}")
        count = 0
        try:
            tree = ET.parse(str(self.file_path))
            root = tree.getroot()
        except Exception as exc:
            self.emit("log", f"ERROR: Failed to parse XML: {exc}")
            return

        results = root.findall(".//results/result")
        if not results:
            results = root.findall(".//result")

        for result in results:
            name_el = result.find("name")
            raw_title = name_el.text.strip() if name_el is not None and name_el.text else "Unknown"
            title = _normalize_title(raw_title)

            host_el = result.find("host")
            ip = ""
            hostname = ""
            if host_el is not None:
                ip = (host_el.text or "").strip()
                hn_el = host_el.find("hostname")
                if hn_el is not None and hn_el.text:
                    hostname = hn_el.text.strip()

            port_num = 0
            protocol = "tcp"
            service = ""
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
                service = port_str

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
            cvss_vector = ""
            cves = []
            description = ""
            solution = ""
            tags_dict = {}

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
                        ref_type = (ref.get("type") or "").lower()
                        ref_id = ref.get("id", "")
                        if ref_type == "cve" and ref_id:
                            cves.append(ref_id)

            desc_el = result.find("description")
            result_desc = ""
            if desc_el is not None and desc_el.text:
                result_desc = desc_el.text.strip()

            sol_el = result.find("solution")
            if sol_el is not None and sol_el.text:
                solution = sol_el.text.strip()

            qod_val = None
            qod_el = result.find("qod")
            if qod_el is not None:
                qod_value_el = qod_el.find("value")
                if qod_value_el is not None and qod_value_el.text:
                    try:
                        qod_val = int(qod_value_el.text.strip())
                    except (ValueError, TypeError):
                        pass

            _has_exploit = tags_dict.get("exploit_available", "").lower() == "true"

            finding = {
                "id":               str(uuid.uuid4()),
                "tool":             "openvas",
                "title":            title,
                "datetime":         datetime.datetime.now().isoformat(),
                "ip":               ip,
                "port":             port_num,
                "hostname":         hostname,
                "risk":             risk,
                "command":          f"OpenVAS NVT {nvt_oid}" if nvt_oid else "OpenVAS scan",
                "description":      description or result_desc,
                "output":           result_desc[:4096],
                "output_file":      "",
                "cves":             ",".join(cves),
                "sources":          "openvas",
                "service":          service or protocol,
                "affected":         f"{ip}:{port_num}" if port_num else ip,
                "remediation":      solution,
                "exploitdb":        _has_exploit,
                "metasploit":       False,
                "exploit_details":  [],
                "openvas_nvt_oid":  nvt_oid,
                "openvas_nvt_name": raw_title,
                "cvss_score":       severity_val if severity_val and severity_val > 0 else None,
                "cvss_vector":      cvss_vector,
                "see_also":         [],
                "qod":              qod_val,
            }
            yield ("finding", finding)
            count += 1

        self.emit("log", f"Parsed {count} findings from OpenVAS XML")


OpenVASXmlParser = OpenVASParser
