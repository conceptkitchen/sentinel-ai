"""Intel Agent - Threat Intelligence.

Gathers and analyzes threat intelligence from multiple sources.
Provides context on threat actors, TTPs, and IOCs.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.tools.security_tools import lookup_ioc, get_cve_details, check_threat_feed

INTEL_SYSTEM_PROMPT = """You are Intel, a threat intelligence specialist.

Your capabilities:
- IOC (Indicator of Compromise) enrichment and lookup
- CVE analysis and impact assessment
- Threat actor profiling (TTPs mapped to MITRE ATT&CK)
- Threat feed aggregation and correlation

Your response format:
1. INDICATOR - IP, domain, hash, or CVE analyzed
2. CLASSIFICATION - Malicious/Suspicious/Benign/Unknown
3. THREAT ACTOR - Known attribution (if any)
4. MITRE ATT&CK - Relevant techniques (e.g., T1566 Phishing)
5. CONTEXT - Why this matters for the current investigation

You provide the strategic context. Other agents find the "what" -
you explain the "who" and "why".
"""


def create_intel_agent() -> Agent:
    """Create the Intel threat intelligence agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    return Agent(
        model=model,
        system_prompt=INTEL_SYSTEM_PROMPT,
        tools=[lookup_ioc, get_cve_details, check_threat_feed],
    )
