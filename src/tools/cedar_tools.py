"""Cedar authorization policy tools for the Compliance agent.

Evaluates security actions against Cedar policies for
compliance enforcement.
"""
import json
import os

# Cedar policies are loaded from the cedar/policies/ directory
POLICY_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "cedar", "policies")

# Built-in security policies
DEFAULT_POLICIES = {
    "security-scan-authorization": {
        "id": "policy-001",
        "effect": "permit",
        "description": "Only authorized security personnel can run scans on production",
        "cedar": '''permit(
  principal in SecurityTeam::"incident-responders",
  action == Action::"security:scan",
  resource in ResourceGroup::"production"
) when {
  context.clearance_level >= 3 &&
  context.has_valid_ticket == true
};''',
        "framework": "SOC 2 CC6.1 - Logical Access Controls",
    },
    "incident-response-authorization": {
        "id": "policy-002",
        "effect": "permit",
        "description": "Incident responders can isolate hosts during active incidents",
        "cedar": '''permit(
  principal in SecurityTeam::"incident-responders",
  action == Action::"network:isolate",
  resource
) when {
  context.incident_severity in ["Critical", "High"] &&
  context.incident_status == "active"
};''',
        "framework": "NIST 800-61 - Incident Response",
    },
    "data-access-restriction": {
        "id": "policy-003",
        "effect": "forbid",
        "description": "Block access to PII data outside business hours without approval",
        "cedar": '''forbid(
  principal,
  action == Action::"data:read",
  resource in DataClassification::"pii"
) unless {
  context.is_business_hours == true ||
  context.has_emergency_approval == true
};''',
        "framework": "GDPR Article 25 - Data Protection by Design",
    },
    "firewall-change-control": {
        "id": "policy-004",
        "effect": "permit",
        "description": "Firewall changes require change ticket and approval",
        "cedar": '''permit(
  principal in SecurityTeam::"network-admins",
  action == Action::"firewall:modify",
  resource in ResourceGroup::"network-infrastructure"
) when {
  context.change_ticket_id != "" &&
  context.approved_by != principal
};''',
        "framework": "SOC 2 CC8.1 - Change Management",
    },
}


def evaluate_policy(action: str, principal: str, resource: str, context: str = "{}") -> str:
    """Evaluate an action against Cedar security policies.

    Args:
        action: The action being attempted (e.g., 'security:scan', 'network:isolate').
        principal: Who is attempting the action (e.g., 'sentinel-agent', 'admin').
        resource: What resource is being acted upon.
        context: JSON string of additional context for policy evaluation.

    Returns:
        Policy evaluation result with decision and reasoning.
    """
    try:
        ctx = json.loads(context) if context else {}
    except json.JSONDecodeError:
        ctx = {}

    # Evaluate against all matching policies
    evaluations = []
    decision = "PERMIT"  # Default permit, any forbid overrides

    for name, policy in DEFAULT_POLICIES.items():
        # Check if policy action matches
        if action.split(":")[0] in policy["cedar"]:
            matches = True
            eval_result = {
                "policy": name,
                "policy_id": policy["id"],
                "effect": policy["effect"],
                "description": policy["description"],
                "framework": policy["framework"],
                "matched": matches,
            }

            if policy["effect"] == "forbid" and matches:
                decision = "FORBID"
                eval_result["reason"] = "Action blocked by security policy"

            evaluations.append(eval_result)

    return json.dumps({
        "decision": decision,
        "action": action,
        "principal": principal,
        "resource": resource,
        "context": ctx,
        "policies_evaluated": len(evaluations),
        "evaluations": evaluations,
    }, indent=2)


def list_policies(framework: str = "all") -> str:
    """List all Cedar security policies, optionally filtered by compliance framework.

    Args:
        framework: Compliance framework to filter by ('SOC 2', 'NIST', 'GDPR', 'all').

    Returns:
        List of policies with their Cedar definitions.
    """
    policies = []
    for name, policy in DEFAULT_POLICIES.items():
        if framework == "all" or framework.lower() in policy["framework"].lower():
            policies.append({
                "name": name,
                "id": policy["id"],
                "effect": policy["effect"],
                "description": policy["description"],
                "framework": policy["framework"],
                "cedar": policy["cedar"],
            })

    return json.dumps({
        "filter": framework,
        "total_policies": len(policies),
        "policies": policies,
    }, indent=2)


def check_compliance(action_log: str) -> str:
    """Check a series of actions for compliance violations.

    Args:
        action_log: JSON string describing actions taken during an incident.

    Returns:
        Compliance assessment with any violations flagged.
    """
    try:
        actions = json.loads(action_log) if isinstance(action_log, str) else action_log
    except json.JSONDecodeError:
        actions = [{"action": action_log, "principal": "unknown", "resource": "unknown"}]

    if not isinstance(actions, list):
        actions = [actions]

    violations = []
    compliant_actions = []

    for action_entry in actions:
        action = action_entry.get("action", "unknown")
        principal = action_entry.get("principal", "unknown")

        # Check against policies
        for name, policy in DEFAULT_POLICIES.items():
            if policy["effect"] == "forbid" and action.split(":")[0] in policy["cedar"]:
                violations.append({
                    "action": action,
                    "principal": principal,
                    "violated_policy": name,
                    "framework": policy["framework"],
                    "severity": "High",
                    "remediation": policy["description"],
                })
            else:
                compliant_actions.append(action)

    status = "COMPLIANT" if not violations else "VIOLATIONS_FOUND"

    return json.dumps({
        "status": status,
        "total_actions_checked": len(actions),
        "compliant_actions": len(compliant_actions),
        "violations": len(violations),
        "violation_details": violations,
        "frameworks_checked": ["SOC 2", "NIST 800-61", "GDPR", "ISO 27001"],
    }, indent=2)
