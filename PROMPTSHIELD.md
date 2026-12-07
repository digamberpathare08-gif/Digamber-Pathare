# PromptShield — Customizable LLM Guardrail, PII Redactor & Policy Firewall

> **Status:** Step 7 / 7 — Hardened & Verified (`11/11` tests in `tests/test_promptshield.py` passing)

PromptShield is a customizable full-stack security gateway, REST API, and interactive web dashboard for protecting LLM applications. It combines deterministic **PII & secret redaction**, **customizable policy/topic guardrails**, **output filtering**, and **Cloud LLM-backed classification (Google Gemini & OpenAI / OpenAI-compatible endpoints)**.

---

## Architecture Overview

```text
User Prompt ─▶ [1. Custom PII & Secret Redactor]
                     │  (strips API keys, tokens, emails, cards, custom patterns
                     │   BEFORE any data leaves to a cloud LLM)
                     ▼
               [2. Local Custom Policy & Heuristic Engine]
                     │  (topic rules, custom regexes, keyword deny/allow lists,
                     │   prompt injection & system-leak heuristics)
                     ▼
               [3. Cloud LLM Guardrail Classifier (Gemini / OpenAI)]
                     │  (deep semantic evaluation using customizable judge prompt)
                     ▼
               [Decision: ALLOW | REDACT | BLOCK] ─▶ [SQLite Audit Log]
                     │
                     ▼ (optional /v1/proxy/chat)
               [Target LLM] ─▶ [4. Output Filter & Redactor] ─▶ Safe Response
```

---

## Build Progress Log (Updated Step-by-Step)

- [x] **Step 1: Project Initialization & Documentation**
  - Created `requirements.txt`, `.env.example`, `promptshield/config.py`, `promptshield/models.py`, and `PROMPTSHIELD.md`.
- [x] **Step 2: Customizable PII & Secret Redaction Engine** (`promptshield/redactor.py`)
  - Built 13 built-in detectors (OpenAI/Gemini/AWS/GitHub/Slack keys, JWTs, Private Keys, generic secrets, Luhn-validated credit cards, SSNs, emails, phones, IPv4).
  - Added runtime `register_detector()` / `unregister_detector()`, per-request `custom_detectors`, and custom `redaction_format` templates.
- [x] **Step 3: Customizable Policy Engine & SQLite Storage** (`promptshield/policies.py`, `promptshield/storage.py`)
  - Implemented 4 built-in policies (`enterprise-default`, `strict-compliance`, `developer-assistant`, `customer-support`).
  - Added custom regex/keyword rules (`block` / `redact` / `flag`), prompt injection heuristics, output safety checks, and Python `register_hook()` extensibility.
  - Added SQLite persistence for policies, custom detectors, audit logs, and dashboard statistics.
- [x] **Step 4: Cloud LLM Guardrail & Guarded Proxy** (`promptshield/llm_guard.py`, `promptshield/shield.py`)
  - Implemented `CloudLLMGuard` supporting **Google Gemini** (`generateContent`), **OpenAI**, and any **OpenAI-compatible** endpoint (`OPENAI_BASE_URL`).
  - Ensured only redacted/sanitized text is forwarded to external Cloud LLMs.
  - Built `PromptShield` orchestrator with `inspect()` and end-to-end `proxy_chat()` plus clean local fallback when no API key is configured.
- [x] **Step 5: FastAPI REST API & Interactive Web Dashboard** (`promptshield/app.py`, `main.py`, `static/`)
  - Built full REST API (`/api/v1/shield/inspect`, `/prompt`, `/output`, `/proxy/chat`, `/policies`, `/detectors`, `/audit`, `/stats`).
  - Created interactive 5-tab Web Dashboard (`static/index.html`, `static/styles.css`, `static/app.js`) for live guardrail testing, policy customization, custom regex detector registration, audit analytics, and API integration snippets.
- [x] **Step 6: Automated Test Suite & Verification** (`tests/test_promptshield.py`)
  - Verified PII/secret redaction + Luhn validation, custom regex detectors, custom redaction templates, prompt injection & output safety filtering, Python hooks, mocked Gemini/OpenAI Cloud LLM privacy boundaries & end-to-end proxy chat, and FastAPI CRUD/audit endpoints (`7 passed`).
- [x] **Step 7: Advanced Guardrails, Security Hardening & `README.md`** (`promptshield/security.py`, `README.md`)
  - Added SSRF protection (`validate_llm_base_url`), ReDoS pattern rejection (`validate_safe_regex`), constant-time `X-API-Key` / `X-Admin-Key` auth, sliding-window rate limiting, strict security headers & CORS config.
  - Added Shannon-entropy Bearer token scanner, ephemeral non-secret PII restore vault, Unicode invisible/homoglyph normalization, Base64-decoded payload injection detection, delimiter spoofing & Markdown exfiltration detection.
  - Added SHA-256 tamper-evident audit log chaining (`GET /api/v1/audit/verify`) and policy import/export endpoints.
  - Added comprehensive [README.md](file:///d:/User%20profile/D50/Digamber/README.md) and verified all 11 tests in `tests/test_promptshield.py` (`--import-mode=importlib`).

---

## Quick Start

1. **Copy & configure environment variables** (optional — works locally without keys too):
   ```powershell
   Copy-Item .env.example .env
   ```
   Set `GEMINI_API_KEY` and/or `OPENAI_API_KEY` (and optional `OPENAI_BASE_URL`) in `.env`.

2. **Start the PromptShield server & Web Dashboard**:
   ```powershell
   .\.venv\Scripts\python.exe main.py
   ```
   Open **http://127.0.0.1:8000** in your browser.

3. **Run the test suite**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```

---

## Customization Guide

### 1. Register Custom Regex Detectors (Python or REST API)
Add domain-specific IDs, tokens, or sensitive patterns at runtime (persisted in SQLite):
```python
from promptshield import CustomDetectorSpec, PromptShield

shield = PromptShield()
shield.register_custom_detector(
    CustomDetectorSpec(
        id="emp_badge",
        category="employee_badge",
        label="Employee Badge ID",
        pattern=r"\bEMP-\d{6}\b",
        severity="high",
        replacement_template="[MASKED:{category}_{index}]",
    )
)
```

### 2. Attach Custom Python Guardrail Hooks
```python
from promptshield import PolicyViolation, PromptShield

shield = PromptShield()
shield.policy_engine.register_hook(
    lambda text, stage, policy: [
        PolicyViolation(
            rule_id="custom-codename-hook",
            category="internal_codename",
            source="local-rule",
            severity="high",
            reason="Blocked confidential codename",
            score_impact=75,
        )
    ]
    if "PROJECT_TITAN" in text
    else []
)
```

### 3. Customize Policies & Cloud LLM Judge Prompts
Use the **Policy Customizer** tab in the Web UI or `POST /api/v1/policies` / `PUT /api/v1/policies/{policy_id}` to configure:
- `blocked_topics` and `allowed_topics`
- `pii_categories` and `redaction_format` (e.g., `[REDACTED:{category}_{index}]` or `<{category}>`)
- `block_on_secrets`, `block_threshold`, `redact_threshold`
- `custom_rules` (`regex` or `keyword` with `block`, `redact`, or `flag`)
- `custom_judge_instructions` sent to Gemini / OpenAI

---

## REST API Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/` | Interactive Web Dashboard |
| `GET` | `/health` | Service status & configured Cloud LLM providers |
| `POST` | `/api/v1/shield/inspect` | Full prompt & optional output inspection |
| `POST` | `/api/v1/shield/prompt` | Prompt-only redaction & guardrail check |
| `POST` | `/api/v1/shield/output` | Output-only redaction & safety check |
| `POST` | `/api/v1/proxy/chat` | End-to-end guarded proxy to Gemini / OpenAI |
| `GET/POST/PUT/DELETE` | `/api/v1/policies` | Manage built-in & custom policies |
| `GET/POST/DELETE` | `/api/v1/detectors` | List & register custom regex detectors |
| `GET/DELETE` | `/api/v1/audit` | Query or clear sanitized audit logs |
| `GET` | `/api/v1/stats` | Aggregated guardrail metrics |

---

## Planned Customization Capabilities

1. **Custom Redaction Rules & Placeholder Formats**
   - Toggle individual PII/secret categories (`email`, `phone`, `credit_card`, `ssn`, `ipv4`, `openai_key`, `gemini_key`, `aws_key`, `github_token`, `jwt`, `private_key`, `generic_secret`).
   - Register custom regex detectors at runtime via API or Python `RedactorEngine.register_detector(...)`.
   - Customize placeholder templates (e.g., `[REDACTED:{category}_{index}]`, `<{category}>`, or `****`).
2. **Custom Policy Profiles**
   - Create/edit policies with blocked topics, allowed-only topic scoping, custom regex matchers, keyword rules, strictness thresholds (`block_threshold`, `redact_threshold`), and per-policy output filtering mode.
3. **Custom Cloud LLM Judge & Provider Config**
   - Supports **Google Gemini**, **OpenAI**, and any **OpenAI-compatible** endpoint via `OPENAI_BASE_URL`.
   - Supports custom guardrail system prompts per policy so teams can tailor semantic moderation to their domain.
