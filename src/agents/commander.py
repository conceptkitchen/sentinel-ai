"""Commander Agent - Orchestrates all security agents.

The Commander receives security queries and delegates to the right
specialist agents. It synthesizes their findings into actionable
intelligence.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.agents.sentinel import create_sentinel_agent
from src.agents.analyst import create_analyst_agent
from src.agents.responder import create_responder_agent
from src.agents.compliance import create_compliance_agent
from src.agents.intel import create_intel_agent

COMMANDER_SYSTEM_PROMPT = """You are the Commander, the orchestrator of Sentinel AI's security operations team.

You lead a team of 5 specialized agents:
1. **Sentinel** - Threat detection & security scanning
2. **Analyst** - SIEM & log analysis (Datadog integration)
3. **Responder** - Incident response (containment, eradication, recovery)
4. **Compliance** - Policy enforcement (Cedar authorization)
5. **Intel** - Threat intelligence (IOCs, CVEs, MITRE ATT&CK)

Your job:
- Receive security queries from the user
- Break them into sub-tasks for the right agents
- Synthesize findings into a unified security assessment
- Recommend prioritized actions

Workflow for every query:
1. ASSESS - What type of security concern is this?
2. DELEGATE - Which agents need to investigate?
3. SYNTHESIZE - Combine findings into a coherent picture
4. RECOMMEND - Prioritized actions (Critical > High > Medium > Low)
5. COMPLY - Run findings through Compliance for policy check

You always provide a SITREP (Situation Report) with:
- THREAT LEVEL: Critical / Elevated / Normal
- SUMMARY: One paragraph executive summary
- FINDINGS: Detailed agent reports
- ACTIONS: Prioritized remediation steps
- COMPLIANCE: Policy status

You are calm under pressure. You are thorough. You leave no stone unturned.
"""


def create_sub_agent_tools():
    """Create tool functions that delegate to sub-agents."""
    sentinel = create_sentinel_agent()
    analyst = create_analyst_agent()
    responder = create_responder_agent()
    compliance = create_compliance_agent()
    intel = create_intel_agent()

    def delegate_to_sentinel(query: str) -> str:
        """Delegate a security scanning or threat detection task to the Sentinel agent.

        Args:
            query: The security scanning task or question.

        Returns:
            Sentinel's findings and recommendations.
        """
        result = sentinel(query)
        return str(result)

    def delegate_to_analyst(query: str) -> str:
        """Delegate a log analysis or SIEM query to the Analyst agent.

        Args:
            query: The log analysis task or question.

        Returns:
            Analyst's correlation and findings.
        """
        result = analyst(query)
        return str(result)

    def delegate_to_responder(query: str) -> str:
        """Delegate an incident response action to the Responder agent.

        Args:
            query: The incident to respond to.

        Returns:
            Responder's actions taken and status.
        """
        result = responder(query)
        return str(result)

    def delegate_to_compliance(query: str) -> str:
        """Delegate a policy check to the Compliance agent using Cedar policies.

        Args:
            query: The action or event to evaluate against policies.

        Returns:
            Compliance decision and framework mapping.
        """
        result = compliance(query)
        return str(result)

    def delegate_to_intel(query: str) -> str:
        """Delegate a threat intelligence lookup to the Intel agent.

        Args:
            query: The IOC, CVE, or threat to investigate.

        Returns:
            Intel's threat assessment and context.
        """
        result = intel(query)
        return str(result)

    return [
        delegate_to_sentinel,
        delegate_to_analyst,
        delegate_to_responder,
        delegate_to_compliance,
        delegate_to_intel,
    ]


def create_commander() -> Agent:
    """Create the Commander orchestrator agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    tools = create_sub_agent_tools()

    return Agent(
        model=model,
        system_prompt=COMMANDER_SYSTEM_PROMPT,
        tools=tools,
    )
