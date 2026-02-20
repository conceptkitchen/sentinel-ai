# Sentinel AI - Product Requirements Document

**Version:** 0.1.0 | **Date:** February 20, 2026 | **Author:** RJ Moscardon

## Vision

Sentinel AI is a multi-agent SecOps platform that gives startups enterprise-grade security operations through AI agent coordination. One natural language query triggers a coordinated response across threat detection, SIEM analysis, incident response, compliance enforcement, and threat intelligence.

## Problem Statement

Startups face the same security threats as enterprises but can't afford a full SOC team. A single security engineer (or none at all) must handle vulnerability management, log analysis, incident response, compliance, and threat intelligence. This is impossible to do well manually.

**Pain Level:** 9/10. One breach can kill a startup. SOC 2 compliance is table stakes for B2B SaaS. Most startups either ignore security or spend 6 figures on tools they can't fully use.

## Target Users

**Primary:** Startup security engineers and CTOs who need SecOps automation.
**Secondary:** Managed security service providers (MSSPs) looking for AI-augmented operations.

## Core Jobs To Be Done (MVP)

1. **Detect threats** - Scan infrastructure, identify vulnerabilities, detect active attacks
2. **Respond to incidents** - Coordinate containment, eradication, and recovery with full audit trail
3. **Enforce compliance** - Evaluate every action against Cedar policies mapped to SOC 2/NIST

## Architecture

6 AI agents, each specialized, all coordinated by the Commander:

| Agent | Specialty | Tools | Why |
|-------|-----------|-------|-----|
| Commander | Orchestration | Delegates to all agents | Single entry point, synthesized output |
| Sentinel | Threat Detection | Port scanning, vuln assessment, log analysis | Find the threats |
| Analyst | SIEM/Monitoring | Datadog logs, metrics, monitors | Correlate and contextualize |
| Responder | Incident Response | Host isolation, IP blocking, incident creation | Stop the bleeding |
| Compliance | Policy Enforcement | Cedar policy evaluation, framework mapping | Keep us legal |
| Intel | Threat Intelligence | IOC lookup, CVE details, threat feeds | Know the enemy |

## Tech Stack

| Layer | Choice | Why |
|-------|--------|-----|
| Agent Framework | Strands Agents SDK | AWS-native, tool binding, multi-agent support |
| Model | Amazon Bedrock (Claude) | Best reasoning for security analysis |
| Observability | Datadog | Real SIEM integration, metrics, alerting |
| Authorization | Amazon Cedar | Policy-as-code, auditable, AWS-native |
| Deployment | Amazon Bedrock AgentCore | Managed agent hosting |

## Success Metrics

- **Demo:** Full incident response workflow in < 2 minutes
- **Agents:** All 5 agents + Commander working in coordination
- **Integration:** Real Datadog API calls, real Cedar policy evaluation
- **Observability:** Agent operations tracked in Datadog dashboard

## Non-Goals (for hackathon)

- Production deployment
- Real network scanning (simulated for safety)
- User authentication/multi-tenancy
- Persistent storage
- UI/frontend

## Risk Mitigation

| Risk | Mitigation |
|------|------------|
| Bedrock access issues | Pre-verify model access, have fallback model ID |
| Datadog API limits | Graceful fallback to simulated data |
| Agent coordination failures | Each agent works independently, Commander synthesizes |
| Time pressure | Phases 1-2 alone = viable demo |

## Demo Script

See `demo/demo_script.md` for the full 5-minute demo walkthrough.
