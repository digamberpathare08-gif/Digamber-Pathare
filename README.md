# PromptShield

**PromptShield** is a Python FastAPI security gateway, REST API, and interactive Web Console for protecting LLM workflows. It provides deterministic **PII & secret redaction**, **Unicode/Base64 evasion defense**, **customizable policy & topic guardrails**, **output safety filtering**, **tamper-evident SQLite audit logs**, and **Cloud LLM moderation & proxying** (Google Gemini and OpenAI / OpenAI-compatible endpoints).

---

## Implemented Features

### 1. PII & Secret Redaction (`promptshield/redactor.py`)
- **14 Built-in Detectors**:
  - **Secrets**: `private_key` (PEM blocks), `openai_key` (`sk-...`), `gemini_key` (`AIza...`), `aws_key` (`AKIA`/`ASIA`), `github_token` (`gh*`/`github_pat_*`), `slack_token` (`xox*`), `jwt` (`eyJ...`), `generic_secret` (`api_key=`/`password=`/etc.), and `high_entropy_secret` (Bearer tokens `>= 20` chars with mixed char classes and Shannon entropy `>= 3.8`).
  - **PII**: `credit_card` (Luhn-validated 13–19 digits), `ssn` (US SSN), `email`, `phone`, and `ipv4`.
- **Custom Detectors & Formats**: Register ReDoS-validated custom regex detectors via `RedactorEngine.register_detector()`, `POST /api/v1/detectors`, or per-request `ShieldRequest.custom_detectors`. Placeholder formatting supports `{category}`, `{label}`, `{index}`, and `{id}` via safe string replacement (`_safe_format_placeholder`).
- **Ephemeral Non-Secret PII Vault (`EphemeralPIIVault`)**: Optional `reversible=True` / `restore_pii_in_response=True` mode stores non-secret PII mappings in an in-memory TTL store (`ttl_seconds=300`) while secrets are never stored in the vault.

### 2. Customizable Policy & Evasion Engine (`promptshield/policies.py`)
- **4 Built-in Policies** (seeded in SQLite): `enterprise-default`, `strict-compliance`, `developer-assistant`, and `customer-support`.
- **Prompt Injection & Evasion Defense**:
  - Invisible Unicode / directional character stripping and NFKC homoglyph normalization (`normalize_text_for_security`).
  - Base64 candidate decoding and recursive injection scanning (`_inspect_encoded_payloads`).
  - Instruction override, system prompt leak, jailbreak persona (`DAN`), chat-template delimiter spoofing (`<|im_start|>system`, `[INST]`, `### System:`), and Markdown image URL exfiltration checks.
- **Output Safety Filtering**: Checks assistant outputs for system prompt exposure, destructive shell commands, Markdown exfiltration links, PII/secrets, and custom rules.
- **Custom Rules & Python Hooks**: Supports `CustomRuleSpec` (`regex` or `keyword`, actions `block` | `redact` | `flag`, `applies_to`: `prompt` | `output` | `both`) and Python callbacks via `PolicyEngine.register_hook()`.

### 3. Cloud LLM Guardrail & Guarded Proxy (`promptshield/llm_guard.py`, `promptshield/shield.py`)
- **Privacy-First Boundary**: Prompts are redacted **before** calling Gemini (`generativelanguage.googleapis.com/v1beta/models/{model}:generateContent`) or OpenAI-compatible (`/chat/completions`).
- **Local Heuristic Fallback**: When `provider="local"` or `provider="auto"` without configured API keys, `CloudLLMGuard.classify()` falls back cleanly to local rules without failing requests.
- **Guarded Proxy Chat (`POST /api/v1/proxy/chat`)**: Shields input -> calls Gemini/OpenAI -> filters & redacts upstream output -> optionally restores non-secret PII from the ephemeral vault.

### 4. Security Controls & Tamper-Evident Audit Storage (`promptshield/security.py`, `promptshield/storage.py`, `promptshield/app.py`)
- **Authentication**: Optional constant-time (`hmac.compare_digest`) `PROMPTSHIELD_API_KEY` (`X-API-Key` or `Authorization: Bearer`) and separate `PROMPTSHIELD_ADMIN_API_KEY` (`X-Admin-Key`) for mutating policies, detectors, and clearing audits.
- **SSRF Validation (`validate_llm_base_url`)**: Enforces `https://` on `base_url` overrides and blocks internal/metadata hostnames and private/loopback/link-local literal IPs (unless `PROMPTSHIELD_ALLOW_LOCAL_LLM_URLS=true` for `localhost`/`127.0.0.1`).
- **ReDoS Validation (`validate_safe_regex`)**: Rejects patterns > 400 chars or containing nested quantifiers such as `(a+)+`.
- **Rate Limiting & Headers**: Per-IP sliding-window rate limiter (`SlidingWindowRateLimiter`, default `120` RPM returning `429` + `Retry-After`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store` on `/api/*`, CSP on HTML, and configurable CORS origins.
- **SHA-256 Hash-Chained Audit Log**: Every `AuditEntry` chains `prev_hash` -> `integrity_hash` in SQLite (`data/promptshield.db`) and is verifiable via `GET /api/v1/audit/verify`.

### 5. Web Console (`static/index.html`, `static/styles.css`, `static/app.js`)
- 5-tab browser UI served at `/`: **Guardrail Playground**, **Policy Customizer**, **Custom Detectors**, **Audit & Analytics** (including **Verify Integrity Chain**), and **API Integration**, plus an API key unlock bar when `PROMPTSHIELD_API_KEY` is enabled.

---

## Technologies Used

- **Language**: Python 3.13 (`3.13.0` in `.venv`)
- **Web Framework & ASGI Server**: FastAPI (`0.165.2`), Uvicorn (`0.55.0`)
- **Validation & HTTP Client**: Pydantic v2 (`2.14.4`), HTTPX (`0.29.0`), `python-dotenv` (`1.2.4`)
- **Database**: SQLite via Python stdlib `sqlite3`
- **Frontend**: Vanilla HTML5, CSS3, and ES6+ JavaScript (`fetch` API, zero Node build dependency)
- **Testing**: `pytest` (`9.2.0`) with `anyio` (`4.16.0`) and `fastapi.testclient.TestClient`

---

## Project Structure

```text
Digamber/
├── .dockerignore             # Excludes venv, caches, local DB & secrets from Docker image
├── .env.example              # Environment configuration template
├── Dockerfile                # Non-root Python 3.13 container for Render / Fly.io / Cloud Run
├── Procfile                  # Web process command for Railway / Heroku
├── render.yaml               # Render Blueprint specification
├── main.py                   # Uvicorn entry point (python main.py)
├── requirements.txt          # Python package requirements
├── README.md                 # Project overview & usage documentation
├── PROMPTSHIELD.md           # Step-by-step build log & customization guide
├── PROJECT_REQUIREMENTS.md   # Functional, security, and technical requirements
├── DEVELOPMENT_LOG.md        # Chronological engineering log & decisions
├── TASKS.md                  # Completed vs pending tasks & backlog
├── HANDOFF.md                # Operational handoff, known bugs & next steps
├── test_promptshield.py      # Older 307-line root test copy (see Known Bugs)
├── data/
│   └── promptshield.db       # SQLite database (auto-created on app import/init)
├── promptshield/
│   ├── __init__.py           # Package exports
│   ├── app.py                # FastAPI routes, auth dependencies & middleware
│   ├── config.py             # ShieldConfig loaded from environment variables
│   ├── llm_guard.py          # Gemini & OpenAI REST classifier + proxy client
│   ├── models.py             # Pydantic request, policy, decision & audit schemas
│   ├── policies.py           # Built-in policies, evasion checks & custom rules
│   ├── redactor.py           # PII/secret detectors, entropy scan & PII vault
│   ├── security.py           # SSRF, ReDoS, Unicode, entropy, auth & rate limiter
│   ├── shield.py             # PromptShield orchestrator
│   └── storage.py            # SQLite CRUD & SHA-256 audit log hash chain
├── static/
│   ├── index.html            # 5-tab Web Dashboard markup
│   ├── styles.css            # Dark security theme styles
│   └── app.js                # Dashboard client logic
└── tests/
    └── test_promptshield.py  # Current 11-test unit, security & API test suite
```

---

## Quick Start

1. **Activate / use the virtual environment**:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. **Configure environment (optional)**:
   ```powershell
   Copy-Item .env.example .env
   ```
3. **Run the server**:
   ```powershell
   .\.venv\Scripts\python.exe main.py
   ```
   Open `http://127.0.0.1:8000` in your browser.
4. **Run the test suite**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v
   ```
   *(See [HANDOFF.md](file:///d:/User%20profile/D50/Digamber/HANDOFF.md) regarding the duplicate root `test_promptshield.py` file.)*

---

## Cloud Hosting & Deployment

PromptShield includes ready-to-use deployment files (`Dockerfile`, `.dockerignore`, `Procfile`, `render.yaml`) and automatically honors cloud-assigned `PORT` variables (`0.0.0.0:$PORT`):

- **Render (`render.yaml`)**: Push this folder to GitHub, select **New -> Blueprint** on Render, and connect the repo. Render automatically provisions `PROMPTSHIELD_API_KEY` and `PROMPTSHIELD_ADMIN_API_KEY` and health-checks `/health`.
- **Railway (`Procfile` or `Dockerfile`)**: Create a new Railway project from your GitHub repo or run `railway up`; Railway reads `Procfile` (`uvicorn promptshield.app:app --host 0.0.0.0 --port ${PORT:-8000}`).
- **Fly.io / Docker (`Dockerfile`)**:
  ```bash
  docker build -t promptshield .
  docker run -p 8000:8000 -e PROMPTSHIELD_API_KEY=your-secret-key promptshield
  ```
- **Important for Public Hosting**: Always set `PROMPTSHIELD_API_KEY` and `PROMPTSHIELD_ADMIN_API_KEY` before exposing PromptShield on the public internet, and mount a persistent volume at `/app/data` if you want SQLite policies and audit logs to survive container restarts.
