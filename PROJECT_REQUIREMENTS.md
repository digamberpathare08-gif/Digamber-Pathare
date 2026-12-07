# Project Requirements — PromptShield

This document captures the functional, security, and technical requirements derived from the project scope and verified against the current codebase in `d:\User profile\D50\Digamber`.

---

## 1. Functional Requirements

| ID | Requirement | Status | Codebase Reference |
| --- | --- | --- | --- |
| FR-01 | Detect and redact PII (`email`, `phone`, `ssn`, Luhn-validated `credit_card`, `ipv4`) with configurable placeholders | **Implemented** | [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py) |
| FR-02 | Detect and redact secrets (`private_key`, `openai_key`, `gemini_key`, `aws_key`, `github_token`, `slack_token`, `jwt`, `generic_secret`, `high_entropy_secret`) | **Implemented** | [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py) |
| FR-03 | Runtime registration and SQLite persistence of custom regex detectors + per-request `custom_detectors` | **Implemented** | [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py), [app.py](file:///d:/User%20profile/D50/Digamber/promptshield/app.py) |
| FR-04 | Optional reversible non-secret PII tokenization (`EphemeralPIIVault`) without ever storing secrets | **Implemented (API/SDK only; no UI toggle)** | [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py), [shield.py](file:///d:/User%20profile/D50/Digamber/promptshield/shield.py) |
| FR-05 | Policy management: 4 built-in presets (`enterprise-default`, `strict-compliance`, `developer-assistant`, `customer-support`) + CRUD for custom policies | **Implemented** | [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py), [storage.py](file:///d:/User%20profile/D50/Digamber/promptshield/storage.py) |
| FR-06 | Custom policy rules (`regex` / `keyword`, actions `block` \| `redact` \| `flag`, `applies_to`: `prompt` \| `output` \| `both`) and Python hooks (`register_hook`) | **Implemented** | [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py) |
| FR-07 | Policy JSON export & import endpoints (`GET /api/v1/policies/{id}/export`, `POST /api/v1/policies/import`) | **Implemented in API (UI buttons pending)** | [app.py](file:///d:/User%20profile/D50/Digamber/promptshield/app.py) |
| FR-08 | Topic guardrails: `blocked_topics` local + Cloud LLM enforcement; `allowed_topics` enforcement | **Partial** (`blocked_topics` enforced locally + in Cloud LLM; `allowed_topics` passed to Cloud LLM judge only, not enforced in local-only mode) | [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py), [llm_guard.py](file:///d:/User%20profile/D50/Digamber/promptshield/llm_guard.py) |
| FR-09 | Prompt injection & evasion detection (instruction override, system prompt leak, jailbreak persona, delimiter spoofing, Markdown exfiltration, invisible Unicode stripping, NFKC normalization, Base64 payload decoding) | **Implemented** | [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py), [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py) |
| FR-10 | Output filtering on assistant responses (`target_response` inspection and proxy response filtering) | **Implemented** | [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py), [shield.py](file:///d:/User%20profile/D50/Digamber/promptshield/shield.py) |
| FR-11 | Cloud LLM guardrail classification & guarded proxy chat for Google Gemini and OpenAI / OpenAI-compatible endpoints | **Implemented** (verified with mocked transports; live cloud calls not run in CI) | [llm_guard.py](file:///d:/User%20profile/D50/Digamber/promptshield/llm_guard.py) |
| FR-12 | Streaming (SSE) proxy chat completion | **Pending** | — |
| FR-13 | Interactive Web Dashboard (Playground, Policy Customizer, Custom Detectors, Audit & Analytics, API Integration) | **Implemented** | [static/index.html](file:///d:/User%20profile/D50/Digamber/static/index.html), [static/app.js](file:///d:/User%20profile/D50/Digamber/static/app.js) |

---

## 2. Security Requirements

| ID | Requirement | Status | Codebase Reference |
| --- | --- | --- | --- |
| SR-01 | Strip PII & secrets before forwarding prompts to external Cloud LLMs | **Implemented** | [shield.py](file:///d:/User%20profile/D50/Digamber/promptshield/shield.py) |
| SR-02 | Never store raw secrets in SQLite audit logs (store masked previews & sanitized prompt previews) | **Implemented** | [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py), [shield.py](file:///d:/User%20profile/D50/Digamber/promptshield/shield.py) |
| SR-03 | Optional API Key (`PROMPTSHIELD_API_KEY`) & Admin Key (`PROMPTSHIELD_ADMIN_API_KEY`) using constant-time comparison | **Implemented** | [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py), [app.py](file:///d:/User%20profile/D50/Digamber/promptshield/app.py) |
| SR-04 | SSRF validation on custom `base_url` overrides (HTTPS required; blocks private/loopback/link-local IPs & metadata hostnames unless `PROMPTSHIELD_ALLOW_LOCAL_LLM_URLS=true`) | **Implemented (literal IP & hostname checks; DNS rebinding check pending)** | [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py) |
| SR-05 | ReDoS defense on custom regex detectors & policy regex rules (length cap + nested quantifier rejection) | **Implemented** | [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py) |
| SR-06 | Per-IP rate limiting (`PROMPTSHIELD_RATE_LIMIT_RPM`) and HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Cache-Control: no-store`) | **Implemented (single-process in-memory limiter)** | [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py), [app.py](file:///d:/User%20profile/D50/Digamber/promptshield/app.py) |
| SR-07 | Tamper-evident audit log integrity via SHA-256 hash chaining (`GET /api/v1/audit/verify`) | **Implemented** | [storage.py](file:///d:/User%20profile/D50/Digamber/promptshield/storage.py) |
| SR-08 | Multi-user RBAC, scoped tokens, and distributed Redis rate-limiter/vault | **Pending** | — |

---

## 3. Non-Functional & Environment Constraints

- **Target OS / Runtime**: Windows environment with Python `3.13.0` (Node.js/npm is not installed on the host, dictating a zero-build static frontend served directly by FastAPI).
- **Database**: Local SQLite file (`data/promptshield.db` by default, configurable via `PROMPTSHIELD_DB_PATH`).
- **Input Limits**: `ShieldRequest.prompt` and `target_response` capped at `50,000` characters at schema level and `PROMPTSHIELD_MAX_PROMPT_CHARS` (`32,000` default) at runtime.
