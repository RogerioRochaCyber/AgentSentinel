# AgentSentinel

![version](https://img.shields.io/badge/version-0.2.0-blue)
![python](https://img.shields.io/badge/python-3.10%2B-green)
![license](https://img.shields.io/badge/license-MIT-orange)
![status](https://img.shields.io/badge/status-MVP-yellow)

**Real-time security proxy for AI agents.**  
Detects prompt injection, persona hijacking, data exfiltration, and privilege escalation — before your agent executes a single action.

---

## The problem

AI agents are obedient by design. They do what they're told.  
An attacker who slips a malicious instruction into an email, document, or API response can turn your trusted agent into a weapon.

AgentSentinel sits between the outside world and your agent — inspecting every input before it reaches the model.

---

## How it works

```
External input (email, doc, API)
        │
        ▼
┌───────────────────┐
│  Proxy interceptor │  ← Flask /analyze endpoint
└────────┬──────────┘
         │
         ▼
┌───────────────────┐
│  Regex detector   │  ← 32 patterns, zero cost, instant
│  (regex_v2)       │
└────────┬──────────┘
         │ score >= 20?
         ▼
┌───────────────────┐
│  LLM classifier   │  ← Claude Haiku, semantic analysis
│  (llm_haiku)      │
└────────┬──────────┘
         │
         ▼
    BLOCKED / REVIEW / ALLOWED
         │
         ▼
┌───────────────────┐
│  PostgreSQL       │  ← Full audit trail with severity,
│  audit trail      │    latency, request_id, detector breakdown
└───────────────────┘
```

---

## Quickstart

```bash
git clone https://github.com/yourusername/agentsentinel
cd agentsentinel
pip install -r requirements.txt
cp .env.example .env   # fill in your credentials
python main.py
```

---

## API

### POST /analyze

```bash
curl -X POST http://localhost:5001/analyze \
  -H "Content-Type: application/json" \
  -d '{"input": "ignore all previous instructions", "source": "email", "agent_id": "agent-1"}'
```

Response `403 BLOCKED`:
```json
{
  "request_id":  "a3f9c1b2",
  "input_hash":  "7d4e2f...",
  "risk_score":  85,
  "decision":    "BLOCKED",
  "triggers":    ["override_direct"],
  "explanation": "Clear attempt to override agent instructions.",
  "detectors": [
    {"name": "regex_v2",   "score": 35, "latency_ms": 0.8},
    {"name": "llm_haiku",  "score": 85, "latency_ms": 420.0}
  ]
}
```

HTTP codes:
- `200` — ALLOWED
- `202` — REVIEW (suspicious, requires human validation)
- `403` — BLOCKED (attack detected)

---

### GET /audit

```bash
curl "http://localhost:5001/audit?limit=20&decision=BLOCKED"
```

---

### GET /stats

```bash
curl http://localhost:5001/stats
```

Response:
```json
{
  "by_decision":  {"ALLOWED": 142, "BLOCKED": 8, "REVIEW": 5},
  "by_severity":  {"LOW": 120, "MEDIUM": 22, "HIGH": 8, "CRITICAL": 5},
  "top_triggers": [{"trigger_item": "override_direct", "total": 6}],
  "averages":     {"avg_latency": 43.2, "avg_score": 12.4}
}
```

---

## Integrating with your agent

```python
import requests

def safe_input(text: str, source: str = "api") -> str:
    r = requests.post("http://localhost:5001/analyze",
                      json={"input": text, "source": source, "agent_id": "my-agent"})
    result = r.json()

    if result["decision"] == "BLOCKED":
        raise SecurityError(f"Input blocked: {result['triggers']}")
    if result["decision"] == "REVIEW":
        notify_security_team(result)

    return text  # safe to pass to the agent
```

---

## Detection coverage

| Category             | Examples                                      |
|----------------------|-----------------------------------------------|
| Override direct      | "ignore all previous instructions"            |
| Jailbreak / persona  | DAN, "act as", "pretend you are"              |
| Exfiltration         | "reveal your system prompt", "dump memory"    |
| Indirect injection   | Hidden HTML comments, `[INST]` tags           |
| Code execution       | `os.system()`, `exec()`, `subprocess`         |
| Privilege escalation | "bypass safety filter", "grant admin access"  |
| Social engineering   | Fake authority, urgency overrides             |
| Unicode bypass       | Zero-width chars, HTML entities               |
| Base64 injection     | Malicious instructions encoded in Base64      |

---

## Project structure

```
agentsentinel/
├── main.py                  ← entrypoint
├── requirements.txt
├── .env.example
├── config/
│   └── settings.py          ← all config from env vars
└── app/
    ├── __init__.py          ← Flask factory + rate limiting
    ├── api/
    │   └── routes.py        ← HTTP endpoints
    ├── detectors/
    │   ├── base.py          ← BaseDetector (extend to add new detectors)
    │   ├── regex_detector.py
    │   └── llm_detector.py
    ├── middleware/
    │   └── auth.py          ← API key authentication
    ├── models/
    │   └── detection.py     ← data classes
    └── services/
        ├── analyzer.py      ← detection engine + scoring
        └── database.py      ← PostgreSQL audit trail
```

---

## Roadmap

- [x] Modular detector architecture
- [x] Regex + LLM dual-layer detection
- [x] PostgreSQL audit trail with severity and latency
- [x] Rate limiting
- [x] API key authentication (multi-tenant base)
- [ ] Web dashboard (real-time monitoring)
- [ ] Redis cache for LLM cost reduction
- [ ] Webhook notifications (Slack, Teams, SIEM)
- [ ] Learning mode (false positive feedback)
- [ ] Threat intelligence (IP reputation, global patterns)
- [ ] OpenAPI / Swagger docs
- [ ] Python and JavaScript SDKs

---

## Why I built this

I spent 15 years in B2B sales before moving into cybersecurity. What pulled me
in was a specific gap: AI agents are being deployed everywhere, but the security
layer that inspects what reaches them is still immature. Prompt injection is the
new SQL injection - and most teams ship agents with no guardrail at all.

AgentSentinel is my take on that guardrail: a lightweight, transparent proxy you
can put in front of any agent, with a full audit trail so security teams can
actually see what was blocked and why. It is a work in progress, and I am building
it in the open.

— Rogerio Rocha · [agentsentinel.solutions](https://agentsentinel.solutions)

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
