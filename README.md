# Sentinel AI

**Multi-Agent SecOps Platform** powered by Amazon Bedrock, Strands Agents, AgentCore, and Datadog.

Built at the AWS x Anthropic x Datadog GenAI Hackathon 2026.

## What It Does

Sentinel AI is a multi-agent security operations platform that orchestrates 5 specialized AI agents to detect threats, analyze security events, respond to incidents, enforce compliance, and gather threat intelligence.

## Architecture

```
                    +------------------+
                    |    COMMANDER     |
                    | (Orchestrator)   |
                    +--------+---------+
                             |
            +-------+--------+--------+-------+
            |       |        |        |       |
       +----+--+ +--+---+ +--+---+ +--+--+ +--+---+
       |SENTINEL| |ANALYST| |RESPOND| |COMPLY| |INTEL |
       |Scanner | | SIEM  | |  IR   | |Cedar | | TI   |
       +--------+ +-------+ +-------+ +------+ +------+
            |       |        |        |       |
       [Ports]  [Datadog] [Actions] [Cedar] [Feeds]
       [CVEs]   [Logs]    [Isolate] [SOC2]  [MITRE]
       [IOCs]   [Metrics] [Block]   [NIST]  [CVEs]
```

### Agents

| Agent | Role | Tools |
|-------|------|-------|
| **Commander** | Orchestrates all agents, synthesizes findings | Delegates to all agents |
| **Sentinel** | Threat detection, port scanning, vulnerability assessment | scan_ports, check_vulnerabilities, analyze_logs |
| **Analyst** | SIEM, log correlation, metrics monitoring | query_logs, query_metrics, list_monitors (Datadog) |
| **Responder** | Incident response, containment, remediation | isolate_host, block_ip, create_incident |
| **Compliance** | Policy enforcement via Cedar, framework mapping | evaluate_policy, list_policies, check_compliance |
| **Intel** | Threat intelligence, IOC enrichment, MITRE ATT&CK | lookup_ioc, get_cve_details, check_threat_feed |

### Tech Stack

- **AI Framework:** [Strands Agents SDK](https://github.com/strands-agents/strands-agents-python)
- **Model Provider:** Amazon Bedrock (Claude)
- **Observability:** Datadog (logs, metrics, events, monitors)
- **Authorization:** Amazon Cedar (policy-as-code)
- **Deployment:** Amazon Bedrock AgentCore

## Quick Start

```bash
# Clone
git clone https://github.com/conceptkitchen/sentinel-ai.git
cd sentinel-ai

# Install
pip install -r requirements.txt

# Configure
cp .env.example .env
# Edit .env with your AWS and Datadog credentials

# Run
python -m src.main
```

## Example Queries

```
sentinel> Scan my production servers for vulnerabilities
sentinel> Analyze authentication logs for the last hour
sentinel> We have a potential data breach - investigate and respond
sentinel> Check if our incident response actions are SOC 2 compliant
sentinel> Look up threat intelligence on IP 198.51.100.23
```

## Cedar Policies

Security policies are defined in `cedar/policies/security.cedar` and enforce:
- Scan authorization (who can scan what)
- Incident response permissions (isolation during active incidents)
- PII data access controls (business hours + emergency approval)
- Firewall change management (ticket + approval required)
- Agent delegation limits (prevent infinite delegation chains)

## Observability

All agent operations are tracked in Datadog:
- `sentinel.agent.calls` - Agent invocation count
- `sentinel.agent.duration` - Agent response time
- `sentinel.agent.errors` - Error count by agent
- Custom events for incidents and findings

## Team

Built by [RJ Moscardon](https://github.com/conceptkitchen) at The Concept Kitchen.

## License

MIT
