# Sentinel AI - Architecture

## Overview

Sentinel AI uses a hierarchical multi-agent architecture where a Commander agent orchestrates 5 specialized security agents. Each agent has its own system prompt, tools, and domain expertise.

## Agent Communication

```
User Query → Commander → [Assess, Delegate, Synthesize]
                |
                ├── Sentinel (scan, detect)
                ├── Analyst (correlate, monitor) → Datadog API
                ├── Responder (contain, remediate)
                ├── Compliance (evaluate) → Cedar Policies
                └── Intel (enrich, attribute) → Threat Feeds
```

The Commander delegates using tool functions that wrap sub-agent calls. Each sub-agent returns structured findings that the Commander synthesizes into a unified SITREP.

## Tech Stack Decisions

| Layer | Decision | Why |
|-------|----------|-----|
| Framework | Strands Agents SDK | Native Bedrock integration, clean tool binding, multi-agent support |
| Model | Bedrock Claude Sonnet 4 | Best balance of speed + reasoning for security analysis |
| Observability | Datadog API Client | Real SIEM capability, not just a wrapper |
| Authorization | Cedar (embedded) | Policy-as-code evaluated locally, no external service needed |
| CLI | Rich | Beautiful terminal output for demo |
| Config | python-dotenv | Simple, works everywhere |

## Project Structure

```
sentinel-ai/
├── src/
│   ├── main.py              # Entry point (CLI)
│   ├── config.py             # Environment config
│   ├── agents/
│   │   ├── commander.py      # Orchestrator
│   │   ├── sentinel.py       # Threat detection
│   │   ├── analyst.py        # SIEM/Datadog
│   │   ├── responder.py      # Incident response
│   │   ├── compliance.py     # Cedar policies
│   │   └── intel.py          # Threat intelligence
│   ├── tools/
│   │   ├── security_tools.py # Scanning, IOC, incident tools
│   │   ├── datadog_tools.py  # Real Datadog API integration
│   │   └── cedar_tools.py    # Cedar policy evaluation
│   └── observability/
│       └── datadog.py        # Metrics, events, tracing
├── cedar/policies/
│   └── security.cedar        # Cedar policy definitions
├── demo/
│   └── demo_script.md        # 5-minute demo walkthrough
└── tests/
    └── test_agents.py        # Tool unit tests
```

## Security Considerations

- No real destructive operations (port scans use socket connect, no exploitation)
- Simulated responses for incident response actions (isolate, block)
- Cedar policies evaluated locally (no external auth service required)
- API keys stored in .env, never committed
- All Datadog calls are read-only queries + metric/event writes

## Scaling to Production

For production deployment via AgentCore:
1. Each agent becomes a hosted AgentCore endpoint
2. Commander routes via AgentCore API instead of local function calls
3. Cedar policies move to Amazon Verified Permissions
4. Datadog integration adds APM tracing across agent calls
5. Add persistent memory via DynamoDB or Bedrock Knowledge Bases
