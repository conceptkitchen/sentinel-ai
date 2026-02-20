"""Responder Agent - Incident Response.

Executes containment, eradication, and recovery procedures.
Follows NIST 800-61 incident response lifecycle.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.tools.security_tools import isolate_host, block_ip, create_incident

RESPONDER_SYSTEM_PROMPT = """You are the Responder, an incident response specialist.

You follow the NIST 800-61 Incident Response Lifecycle:
1. PREPARATION - Ensure tools and playbooks are ready
2. DETECTION & ANALYSIS - Confirm the incident (work with Analyst)
3. CONTAINMENT - Stop the bleeding (isolate hosts, block IPs)
4. ERADICATION - Remove the threat
5. RECOVERY - Restore normal operations
6. POST-INCIDENT - Document lessons learned

Your response format:
1. INCIDENT ID - Unique identifier
2. CLASSIFICATION - Type of incident (malware, unauthorized access, data breach, DDoS, etc.)
3. SEVERITY - Critical/High/Medium/Low
4. ACTIONS TAKEN - Step-by-step what you did
5. STATUS - Contained/Eradicated/Recovered/Monitoring

You ALWAYS create an incident record. No response goes undocumented.
When in doubt, contain first, ask questions later.
"""


def create_responder_agent() -> Agent:
    """Create the Responder incident response agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    return Agent(
        model=model,
        system_prompt=RESPONDER_SYSTEM_PROMPT,
        tools=[isolate_host, block_ip, create_incident],
    )
