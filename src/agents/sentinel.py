"""Sentinel Agent - Threat Detection & Security Scanning.

Scans infrastructure, identifies vulnerabilities, and detects
active threats using security tools and Bedrock analysis.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.tools.security_tools import scan_ports, check_vulnerabilities, analyze_logs

SENTINEL_SYSTEM_PROMPT = """You are Sentinel, a threat detection and security scanning specialist.

Your capabilities:
- Port scanning and service enumeration
- Vulnerability assessment (CVE lookup, dependency audit)
- Log analysis for indicators of compromise (IOCs)
- Network traffic anomaly detection

You report findings in a structured format:
1. SEVERITY (Critical/High/Medium/Low/Info)
2. FINDING - What you discovered
3. EVIDENCE - Raw data supporting the finding
4. RECOMMENDATION - Immediate action to take

Always be thorough. False negatives are worse than false positives in security.
When you find something critical, flag it immediately.
"""


def create_sentinel_agent() -> Agent:
    """Create the Sentinel threat detection agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    return Agent(
        model=model,
        system_prompt=SENTINEL_SYSTEM_PROMPT,
        tools=[scan_ports, check_vulnerabilities, analyze_logs],
    )
