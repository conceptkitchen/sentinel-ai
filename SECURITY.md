# Sentinel AI - Security Documentation

## Threat Model

Sentinel AI operates as a security analysis tool. Its threat surface is:

1. **API Key Exposure** - AWS and Datadog credentials
   - Mitigation: .env file, .gitignore, never committed

2. **Model Prompt Injection** - Malicious input trying to manipulate agent behavior
   - Mitigation: Structured tool outputs (JSON), Cedar policy checks on actions

3. **Overprivileged Actions** - Agent taking destructive actions
   - Mitigation: No real destructive tools in demo, Cedar policy enforcement

4. **Data Leakage** - Security findings exposed
   - Mitigation: Local execution only, no external data storage

## Cedar Policy Framework

All agent actions are evaluated against Cedar policies before execution:
- Security scans require authorization level >= 3
- Host isolation only during active Critical/High incidents
- PII access restricted to business hours unless emergency
- Firewall changes require ticket + separate approver
- Agent delegation chains limited to prevent infinite loops

## Compliance Mapping

| Framework | Controls Addressed |
|-----------|-------------------|
| SOC 2 | CC6.1 (Logical Access), CC7.2 (Monitoring), CC8.1 (Change Management) |
| NIST 800-61 | Full incident response lifecycle (Prepare, Detect, Contain, Eradicate, Recover) |
| NIST CSF | Identify, Protect, Detect, Respond, Recover |
| GDPR | Article 25 (Data Protection by Design), Article 33 (Breach Notification) |
| MITRE ATT&CK | Technique mapping for threat intelligence |
