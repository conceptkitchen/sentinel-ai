"""Basic tests for Sentinel AI agents."""
import json


def test_security_tools_scan_ports():
    from src.tools.security_tools import scan_ports
    result = json.loads(scan_ports("localhost", "80,443"))
    assert "target" in result
    assert "results" in result
    assert result["total_scanned"] == 2


def test_security_tools_check_vulnerabilities():
    from src.tools.security_tools import check_vulnerabilities
    result = json.loads(check_vulnerabilities("test-system"))
    assert "findings" in result
    assert len(result["findings"]) > 0


def test_security_tools_analyze_logs():
    from src.tools.security_tools import analyze_logs
    result = json.loads(analyze_logs("auth", time_range="1h"))
    assert "anomalies" in result
    assert "iocs_found" in result


def test_cedar_evaluate_policy():
    from src.tools.cedar_tools import evaluate_policy
    result = json.loads(evaluate_policy(
        action="security:scan",
        principal="sentinel-agent",
        resource="production-server",
    ))
    assert "decision" in result
    assert result["decision"] in ["PERMIT", "FORBID"]


def test_cedar_list_policies():
    from src.tools.cedar_tools import list_policies
    result = json.loads(list_policies())
    assert result["total_policies"] >= 4


def test_cedar_check_compliance():
    from src.tools.cedar_tools import check_compliance
    actions = json.dumps([{"action": "security:scan", "principal": "admin"}])
    result = json.loads(check_compliance(actions))
    assert "status" in result
    assert result["status"] in ["COMPLIANT", "VIOLATIONS_FOUND"]


def test_security_tools_create_incident():
    from src.tools.security_tools import create_incident
    result = json.loads(create_incident(
        title="Test Incident",
        severity="Low",
        description="Test incident for validation",
    ))
    assert result["incident_id"].startswith("INC-")
    assert result["status"] == "open"


def test_security_tools_block_ip():
    from src.tools.security_tools import block_ip
    result = json.loads(block_ip("192.168.1.1", "test block"))
    assert result["status"] == "blocked"
    assert result["ip_address"] == "192.168.1.1"


def test_security_tools_isolate_host():
    from src.tools.security_tools import isolate_host
    result = json.loads(isolate_host("test-host", "test isolation"))
    assert result["status"] == "isolated"
    assert result["hostname"] == "test-host"
