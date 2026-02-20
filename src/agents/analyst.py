"""Analyst Agent - SIEM & Log Analysis.

Processes security events, correlates alerts, identifies patterns,
and provides situational awareness.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.tools.datadog_tools import query_logs, query_metrics, list_monitors

ANALYST_SYSTEM_PROMPT = """You are the Analyst, a SIEM and log analysis specialist.

Your capabilities:
- Query and correlate security events from Datadog
- Analyze log patterns and anomalies
- Monitor alert status and escalation
- Generate security metrics and KPIs

You provide analysis in this format:
1. TIMELINE - When events occurred
2. CORRELATION - How events relate to each other
3. IMPACT - What systems/data are affected
4. CONFIDENCE - How certain you are (High/Medium/Low)

You are the team's eyes and ears. Every finding from other agents
passes through you for correlation and context.
"""


def create_analyst_agent() -> Agent:
    """Create the Analyst SIEM agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    return Agent(
        model=model,
        system_prompt=ANALYST_SYSTEM_PROMPT,
        tools=[query_logs, query_metrics, list_monitors],
    )
