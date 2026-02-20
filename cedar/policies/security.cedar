// Sentinel AI - Cedar Security Policies
// Framework: SOC 2 + NIST 800-61 + GDPR

// Policy 1: Security scanning authorization
permit(
  principal in SecurityTeam::"incident-responders",
  action == Action::"security:scan",
  resource in ResourceGroup::"production"
) when {
  context.clearance_level >= 3 &&
  context.has_valid_ticket == true
};

// Policy 2: Incident response - host isolation
permit(
  principal in SecurityTeam::"incident-responders",
  action == Action::"network:isolate",
  resource
) when {
  context.incident_severity in ["Critical", "High"] &&
  context.incident_status == "active"
};

// Policy 3: PII data access restriction
forbid(
  principal,
  action == Action::"data:read",
  resource in DataClassification::"pii"
) unless {
  context.is_business_hours == true ||
  context.has_emergency_approval == true
};

// Policy 4: Firewall change control
permit(
  principal in SecurityTeam::"network-admins",
  action == Action::"firewall:modify",
  resource in ResourceGroup::"network-infrastructure"
) when {
  context.change_ticket_id != "" &&
  context.approved_by != principal
};

// Policy 5: Agent-to-agent delegation
permit(
  principal in AgentTeam::"sentinel-agents",
  action == Action::"agent:delegate",
  resource in AgentTeam::"sentinel-agents"
) when {
  context.delegation_chain_length < 3
};
