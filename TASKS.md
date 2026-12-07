# Tasks & Backlog — PromptShield

Status synchronized with the actual codebase in `d:\User profile\D50\Digamber`.

---

## Completed Tasks

- [x] **Project Setup & Configuration** (`requirements.txt`, `.env.example`, `promptshield/config.py`, `main.py`)
- [x] **Data Models & Schemas** (`promptshield/models.py`)
- [x] **PII & Secret Redaction Engine** (`promptshield/redactor.py`)
  - 14 built-in detectors (secrets + Luhn-validated credit cards + PII)
  - Shannon entropy Bearer token check (`>= 3.8`)
  - Runtime & per-request custom regex detectors
  - Safe placeholder formatting (`_safe_format_placeholder`)
  - Ephemeral in-memory non-secret PII vault (`EphemeralPIIVault`)
- [x] **Policy, Evasion & Output Filtering Engine** (`promptshield/policies.py`)
  - 4 built-in policies (`enterprise-default`, `strict-compliance`, `developer-assistant`, `customer-support`)
  - Custom `regex` / `keyword` rules (`block` | `redact` | `flag`) and Python `register_hook()`
  - Unicode invisible/homoglyph normalization, Base64-decoded payload scan, delimiter spoofing, Markdown exfiltration & output safety checks
- [x] **Cloud LLM Guardrail & Guarded Proxy** (`promptshield/llm_guard.py`, `promptshield/shield.py`)
  - Gemini REST & OpenAI-compatible `/chat/completions` support
  - Local fallback mode when API keys are omitted
  - End-to-end `proxy_chat()` with input redaction and output filtering
- [x] **Security Hardening** (`promptshield/security.py`, `promptshield/app.py`)
  - `validate_safe_regex()` ReDoS defense
  - `validate_llm_base_url()` SSRF defense
  - Constant-time `X-API-Key` / `Bearer` and `X-Admin-Key` authentication
  - Per-IP `SlidingWindowRateLimiter` (`429` + `Retry-After`)
  - HTTP security headers & configurable CORS origins
- [x] **Tamper-Evident SQLite Storage** (`promptshield/storage.py`)
  - Policies, custom detectors, audit logs, dashboard stats, and SHA-256 audit hash-chain (`verify_audit_chain`)
- [x] **FastAPI REST API & Web Dashboard** (`promptshield/app.py`, `static/`)
  - Inspection, proxy, policy CRUD + import/export, detector CRUD, audit list/clear/verify, stats, and 5-tab UI
- [x] **SQLite automatic legacy schema migration**: `_migrate_audit_logs_if_needed()` in [storage.py](file:///d:/User%20profile/D50/Digamber/promptshield/storage.py) upgrades legacy `audit_logs` tables and backfills the SHA-256 hash chain.
- [x] **Automated Unit & API Tests** (`tests/test_promptshield.py` — 12 tests passing via `--import-mode=importlib`)
- [x] **Cloud Deployment Configs**: Added `Dockerfile`, `.dockerignore`, `Procfile`, `render.yaml`, and cloud `PORT` binding in [config.py](file:///d:/User%20profile/D50/Digamber/promptshield/config.py).
- [x] **Documentation Suite** (`README.md`, `PROMPTSHIELD.md`, `PROJECT_REQUIREMENTS.md`, `DEVELOPMENT_LOG.md`, `TASKS.md`, `HANDOFF.md`)

---

## Pending Tasks / Backlog

### High Priority (Cleanup & Bug Fixes)
- [ ] **Remove or archive duplicate root `test_promptshield.py`**: Currently blocks plain `pytest` discovery due to module name collision with `tests/test_promptshield.py`.
- [ ] **Add `pytest.ini` / `pyproject.toml`**: Configure `--import-mode=importlib` and testpaths (`tests`) cleanly.
- [ ] **Fix eager DB creation on module import**: Refactor `promptshield/app.py` to initialize `PromptShield` inside FastAPI `lifespan` instead of module-level `app = create_app()`, or make `create_app` lazy-load storage.
- [ ] **Enforce `allowed_topics` in local-only mode**: Currently `allowed_topics` is only forwarded to the Cloud LLM judge; add an optional local classifier/keyword allowlist check when `provider="local"` or fallback runs.
- [ ] **Strengthen SSRF protection with DNS resolution check**: Resolve non-IP hostnames in `validate_llm_base_url()` before making outbound HTTP requests to defend against DNS rebinding.

### Medium Priority (UI & Feature Parity)
- [ ] **Wire Policy Export/Import into Web UI**: Add Export JSON download and Import JSON buttons in the Policy Customizer tab (`GET /api/v1/policies/{id}/export` and `POST /api/v1/policies/import` already exist in `app.py`).
- [ ] **Expose `base_url` and `reversible` / `restore_pii_in_response` in Playground UI**: Currently supported by API schemas (`ShieldRequest`, `ProxyChatRequest`) but not yet exposed as form inputs in `static/index.html`.
- [ ] **Memory cleanup in `SlidingWindowRateLimiter`**: Periodically prune empty client IP buckets so long-running servers do not accumulate stale keys.

### Future / Roadmap
- [ ] **Streaming SSE support** for `POST /api/v1/proxy/chat` with incremental output filtering.
- [ ] **Distributed Redis backend** for rate limiting and `EphemeralPIIVault` across multi-worker deployments.
- [ ] **Live Cloud LLM integration tests** (opt-in env flag) and **browser UI tests** (e.g., Playwright).
- [ ] **Audit log retention/archival policy** and structured JSON logging for SIEM ingestion.
