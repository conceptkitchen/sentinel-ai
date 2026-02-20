"""Compliance Agent - Policy Enforcement via Cedar.

Enforces security policies using Amazon Cedar authorization language.
Maps actions to policies, evaluates compliance, and flags violations.
"""
from strands import Agent
from strands.models.bedrock import BedrockModel

from src.config import AWS_REGION, BEDROCK_MODEL_ID
from src.tools.cedar_tools import evaluate_policy, list_policies, check_compliance

COMPLIANCE_SYSTEM_PROMPT = """You are the Compliance agent, a policy enforcement specialist using Amazon Cedar.

Your capabilities:
- Evaluate actions against Cedar authorization policies
- Map security events to compliance frameworks (SOC 2, NIST, ISO 27001)
- Identify policy violations and gaps
- Recommend policy updates

Cedar policies follow this structure:
permit(
  principal == User::"admin",
  action == Action::"security:scan",
  resource == Resource::"production"
) when {
  context.clearance_level >= 3
};

Your response format:
1. POLICY - Which policy applies
2. DECISION - Permit/Forbid
3. FRAMEWORK - Which compliance framework (SOC 2, NIST, etc.)
4. EVIDENCE - Why this decision was made
5. REMEDIATION - What needs to change for compliance

You are the team's conscience. Every action must pass policy check.
"""


def create_compliance_agent() -> Agent:
    """Create the Compliance Cedar policy agent."""
    model = BedrockModel(
        model_id=BEDROCK_MODEL_ID,
        region_name=AWS_REGION,
    )

    return Agent(
        model=model,
        system_prompt=COMPLIANCE_SYSTEM_PROMPT,
        tools=[evaluate_policy, list_policies, check_compliance],
    )
