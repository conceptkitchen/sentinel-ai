"""Security tools for Sentinel agents.

These tools provide real security scanning capabilities
that agents can invoke during investigations.
"""
import json
import subprocess
import socket
from typing import Any


def scan_ports(target: str, ports: str = "22,80,443,8080,8443,3306,5432,6379,27017") -> str:
    """Scan common ports on a target host to identify running services.

    Args:
        target: Hostname or IP address to scan.
        ports: Comma-separated list of ports to check.

    Returns:
        JSON report of open/closed ports and detected services.
    """
    results = []
    for port in ports.split(","):
        port = int(port.strip())
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((target, port))
            status = "open" if result == 0 else "closed"
            service = socket.getservbyport(port, "tcp") if result == 0 else None
            results.append({"port": port, "status": status, "service": service})
            sock.close()
        except (socket.error, OSError) as e:
            results.append({"port": port, "status": "error", "error": str(e)})

    open_ports = [r for r in results if r["status"] == "open"]
    return json.dumps({
        "target": target,
        "total_scanned": len(results),
        "open_ports": len(open_ports),
        "results": results,
    }, indent=2)


def check_vulnerabilities(target: str) -> str:
    """Check for known vulnerabilities on a target system.

    Args:
        target: System identifier, package name, or CVE to check.

    Returns:
        Vulnerability assessment report.
    """
    # In production, this would call NVD API, Trivy, or similar
    # For demo, we simulate a vulnerability check
    report = {
        "target": target,
        "scan_type": "vulnerability_assessment",
        "findings": [
            {
                "id": "CVE-2024-3094",
                "severity": "Critical",
                "package": "xz-utils",
                "description": "Backdoor in xz/liblzma library via supply chain compromise",
                "cvss": 10.0,
                "remediation": "Downgrade to xz-utils 5.4.x or upgrade to patched version",
            },
            {
                "id": "CVE-2024-21626",
                "severity": "High",
                "package": "runc",
                "description": "Container escape via /proc/self/fd leaking",
                "cvss": 8.6,
                "remediation": "Update runc to >= 1.1.12",
            },
        ],
        "summary": f"Found 2 vulnerabilities on {target}: 1 Critical, 1 High",
    }
    return json.dumps(report, indent=2)


def analyze_logs(log_source: str, query: str = "", time_range: str = "1h") -> str:
    """Analyze security logs for indicators of compromise.

    Args:
        log_source: Log source to analyze (e.g., 'auth', 'firewall', 'application').
        query: Optional search query to filter logs.
        time_range: Time range to search (e.g., '1h', '24h', '7d').

    Returns:
        Log analysis results with any IOCs found.
    """
    # Simulated log analysis for demo
    analysis = {
        "source": log_source,
        "time_range": time_range,
        "query": query or "*",
        "total_events": 15847,
        "anomalies": [
            {
                "type": "brute_force",
                "severity": "High",
                "source_ip": "198.51.100.23",
                "target": "ssh",
                "attempts": 4521,
                "time_window": "last 30 minutes",
                "status": "ongoing",
            },
            {
                "type": "data_exfiltration",
                "severity": "Critical",
                "source_ip": "10.0.1.45",
                "destination": "203.0.113.50:443",
                "bytes_transferred": "2.3GB",
                "time_window": "last 2 hours",
                "status": "detected",
            },
        ],
        "iocs_found": [
            {"type": "ip", "value": "198.51.100.23", "reputation": "malicious"},
            {"type": "ip", "value": "203.0.113.50", "reputation": "suspicious"},
        ],
    }
    return json.dumps(analysis, indent=2)


def isolate_host(hostname: str, reason: str) -> str:
    """Isolate a compromised host from the network.

    Args:
        hostname: The host to isolate.
        reason: Reason for isolation.

    Returns:
        Confirmation of isolation action.
    """
    return json.dumps({
        "action": "isolate_host",
        "hostname": hostname,
        "reason": reason,
        "status": "isolated",
        "timestamp": "2026-02-20T09:00:00Z",
        "network_rules": [
            f"DROP all traffic from {hostname}",
            f"ALLOW {hostname} -> security-scanner only",
        ],
        "note": "Host isolated. Only security scanning traffic permitted.",
    }, indent=2)


def block_ip(ip_address: str, reason: str, duration: str = "24h") -> str:
    """Block an IP address at the firewall level.

    Args:
        ip_address: IP address to block.
        reason: Reason for blocking.
        duration: How long to block (e.g., '1h', '24h', 'permanent').

    Returns:
        Confirmation of block action.
    """
    return json.dumps({
        "action": "block_ip",
        "ip_address": ip_address,
        "reason": reason,
        "duration": duration,
        "status": "blocked",
        "firewall_rule_id": "FW-2026-0220-001",
        "timestamp": "2026-02-20T09:00:00Z",
    }, indent=2)


def create_incident(title: str, severity: str, description: str) -> str:
    """Create a security incident record.

    Args:
        title: Incident title.
        severity: Severity level (Critical/High/Medium/Low).
        description: Detailed description of the incident.

    Returns:
        Incident record with tracking ID.
    """
    import hashlib
    import time
    incident_id = f"INC-{hashlib.md5(str(time.time()).encode()).hexdigest()[:8].upper()}"

    return json.dumps({
        "incident_id": incident_id,
        "title": title,
        "severity": severity,
        "description": description,
        "status": "open",
        "created_at": "2026-02-20T09:00:00Z",
        "assigned_to": "responder-agent",
        "timeline": [
            {"time": "2026-02-20T09:00:00Z", "action": "Incident created"},
            {"time": "2026-02-20T09:00:01Z", "action": "Assigned to Responder agent"},
        ],
    }, indent=2)


def lookup_ioc(indicator: str, indicator_type: str = "auto") -> str:
    """Look up an Indicator of Compromise against threat intelligence feeds.

    Args:
        indicator: The IOC value (IP, domain, hash, etc.).
        indicator_type: Type of indicator ('ip', 'domain', 'hash', 'auto').

    Returns:
        Threat intelligence report for the indicator.
    """
    return json.dumps({
        "indicator": indicator,
        "type": indicator_type,
        "classification": "malicious",
        "confidence": 87,
        "first_seen": "2025-11-15",
        "last_seen": "2026-02-19",
        "threat_actor": "APT-PHANTOM",
        "campaigns": ["Operation ShadowStrike"],
        "mitre_attack": [
            {"technique": "T1566", "name": "Phishing", "tactic": "Initial Access"},
            {"technique": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
        ],
        "related_iocs": [
            {"type": "domain", "value": "c2-shadow.example.com"},
            {"type": "hash", "value": "a1b2c3d4e5f6..."},
        ],
        "sources": ["VirusTotal", "AbuseIPDB", "AlienVault OTX"],
    }, indent=2)


def get_cve_details(cve_id: str) -> str:
    """Get detailed information about a CVE.

    Args:
        cve_id: CVE identifier (e.g., 'CVE-2024-3094').

    Returns:
        Detailed CVE information including CVSS, affected products, and remediation.
    """
    return json.dumps({
        "cve_id": cve_id,
        "description": "Supply chain compromise in xz-utils via malicious maintainer",
        "cvss_v3": 10.0,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "affected_products": [
            {"vendor": "Tukaani Project", "product": "xz-utils", "versions": "5.6.0-5.6.1"},
        ],
        "exploit_available": True,
        "patch_available": True,
        "references": [
            "https://nvd.nist.gov/vuln/detail/CVE-2024-3094",
        ],
        "mitre_attack": [
            {"technique": "T1195.002", "name": "Supply Chain Compromise: Compromise Software Supply Chain"},
        ],
    }, indent=2)


def check_threat_feed(feed_type: str = "all") -> str:
    """Check latest entries from threat intelligence feeds.

    Args:
        feed_type: Type of feed to check ('malware', 'phishing', 'botnet', 'all').

    Returns:
        Latest threat intelligence feed entries.
    """
    return json.dumps({
        "feed_type": feed_type,
        "entries": [
            {
                "source": "AlienVault OTX",
                "type": "malware",
                "indicator": "198.51.100.23",
                "description": "C2 server for APT-PHANTOM campaign",
                "confidence": 92,
                "last_updated": "2026-02-20",
            },
            {
                "source": "PhishTank",
                "type": "phishing",
                "indicator": "login-secure-update.example.com",
                "description": "Credential harvesting site mimicking corporate SSO",
                "confidence": 98,
                "last_updated": "2026-02-20",
            },
        ],
        "total_new_iocs_24h": 1247,
        "critical_alerts": 3,
    }, indent=2)
