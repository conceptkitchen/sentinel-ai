# Sentinel AI - Demo Script

## Setup (before demo)
1. Terminal with `python -m src.main` running
2. Datadog dashboard open (if available)
3. Rich console output visible

## Demo Flow (5 minutes)

### 1. Introduction (30s)
"Sentinel AI is a multi-agent SecOps platform. One Commander orchestrates five specialized security agents, each with their own tools and expertise."

### 2. Threat Detection (60s)
```
sentinel> Scan production servers for vulnerabilities and check recent auth logs
```
- Commander delegates to Sentinel (port scan + vuln check) and Analyst (log query)
- Show real-time agent delegation in terminal output
- Point out structured findings (severity, CVEs, recommendations)

### 3. Incident Response (90s)
```
sentinel> We detected a brute force attack from 198.51.100.23 targeting SSH. Investigate and respond.
```
- Commander triggers full incident workflow:
  - Intel enriches the IP (threat feeds, MITRE ATT&CK mapping)
  - Analyst pulls Datadog logs for correlation
  - Responder creates incident, blocks IP, isolates target
  - Compliance checks all actions against Cedar policies
- Show the SITREP output with all agent contributions

### 4. Compliance Check (60s)
```
sentinel> Check if our incident response actions comply with SOC 2 and NIST
```
- Compliance agent evaluates all actions taken
- Cedar policies shown (scan auth, isolation permissions, change control)
- Framework mapping (SOC 2 CC6.1, NIST 800-61)

### 5. Architecture Highlights (30s)
- Strands Agents SDK for agent creation and tool binding
- Amazon Bedrock (Claude) for reasoning
- Real Datadog API integration for SIEM
- Cedar policies for authorization-as-code
- Designed for AgentCore deployment

## Key Differentiators
- Not just chat - agents have REAL tools (port scanning, Datadog queries, incident management)
- Cedar policies provide auditable, code-reviewed authorization
- Every action is tracked in Datadog for full observability
- Follows NIST 800-61 incident response lifecycle
- Multi-agent coordination (not just one agent doing everything)
