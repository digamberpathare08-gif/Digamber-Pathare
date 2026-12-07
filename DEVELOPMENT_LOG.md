# Development Log — PromptShield

Chronological record of engineering milestones, design decisions, bugs discovered during verification, and observed test results.

---

## Timeline & Milestones

### Phase 1 — Environment Discovery & Project Bootstrap
- **Discovery**: Workspace `d:\User profile\D50\Digamber` started empty. Runtime check showed Python `3.13.0` and `pip 24.2`, while `node` and `uv` were not installed on the machine.
- **Setup**: Created isolated virtual environment `.venv` and installed `fastapi==0.165.2`, `uvicorn==0.55.0`, `httpx==0.29.0`, `pydantic==2.14.4`, `python-dotenv==1.2.4`, `pytest==9.2.0` (with `anyio==4.16.0`).
- **Files created**: `requirements.txt`, `.env.example`, `PROMPTSHIELD.md`, `promptshield/config.py`, `promptshield/models.py`.

### Phase 2 — Customizable Redaction, Policy Engine & SQLite Storage
- Built `promptshield/redactor.py` (`RedactorEngine`) with Luhn credit-card validation, secret/PII regex detectors, masked previews for safe audit logging, and runtime `register_detector()` / `unregister_detector()`.
- Built `promptshield/policies.py` (`PolicyEngine`) with 4 built-in presets (`enterprise-default`, `strict-compliance`, `developer-assistant`, `customer-support`), prompt injection & output safety regex rules, custom rule evaluation, and `register_hook()` Python extensibility.
- Built `promptshield/storage.py` (`ShieldStorage`) backed by SQLite (`sqlite3`) for policy, custom detector, and audit persistence.

### Phase 3 — Cloud LLM Guardrail, FastAPI Server & Web Dashboard
- Built `promptshield/llm_guard.py` (`CloudLLMGuard`) supporting Google Gemini REST API and OpenAI / OpenAI-compatible `/chat/completions` endpoints via `httpx.AsyncClient`, with injectable `httpx.AsyncBaseTransport` for offline testing and automatic local-heuristic fallback.
- Built `promptshield/shield.py` (`PromptShield`) orchestrating redaction -> local policy check -> output check -> Cloud LLM classification -> aggregate risk scoring -> audit logging, plus `proxy_chat()`.
- Built `promptshield/app.py`, `main.py`, and the zero-build dashboard in `static/index.html`, `static/styles.css`, and `static/app.js`.

### Phase 4 — Initial Test Verification & Bug Fixes (7/7 Passing)
Running `.\.venv\Scripts\python.exe -m pytest -v` surfaced 2 bugs that were fixed immediately:
1. **Gemini API key length regex**: `AIza[0-9A-Za-z_-]{35}` failed on a 41-character test key. Widened to `\bAIza[0-9A-Za-z_-]{30,50}\b` in [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py).
2. **Custom detector category filtering**: Persisted custom detectors registered via `POST /api/v1/detectors` were skipped when a policy's default `pii_categories` did not explicitly list the new custom category name. Added `is_custom: bool` on `DetectorDefinition` so registered/per-request custom detectors always execute when enabled.
- Re-running pytest resulted in **7 passed, 0 failed**.

### Phase 5 — Security Hardening, Advanced Evasion Defense & Documentation
- Added `promptshield/security.py` with:
  - `validate_safe_regex()` (length cap + nested-quantifier ReDoS rejection)
  - `validate_llm_base_url()` (HTTPS requirement, metadata/internal hostname blocking, private/loopback/link-local literal IP rejection)
  - `normalize_text_for_security()` (zero-width/directional character stripping + NFKC normalization)
  - `shannon_entropy()` (`>= 3.8` bits/char Bearer secret scanner)
  - `verify_api_key()` (`hmac.compare_digest`)
  - `SlidingWindowRateLimiter` (per-IP RPM limit returning `429` + `Retry-After`)
- Added `EphemeralPIIVault` in `promptshield/redactor.py` (stores non-secret PII only; secrets never stored).
- Added Base64 payload decoding inspection, delimiter spoofing, and Markdown exfiltration detection in `promptshield/policies.py`.
- Added SHA-256 hash-chaining (`prev_hash`, `integrity_hash`, `verify_audit_chain()`) in `promptshield/storage.py`.
- Hardened `promptshield/app.py` with auth dependencies (`require_api_auth`, `require_admin_auth`), security headers middleware, configurable CORS origins, and policy import/export endpoints.
- Updated `static/index.html` and `static/app.js` with the API key unlock bar, Base64 evasion sample, and **Verify Integrity Chain** button.

### Phase 6 — Security Test Expansion & Base64 Regex Bug Fix (11/11 Passing)
- Running `.\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v` surfaced two findings:
  1. **Base64 padding word-boundary bug**: `_BASE64_CANDIDATE_RE = r"\b[A-Za-z0-9+/]{20,}={0,2}\b"` failed on padded Base64 strings ending with `=` because `\b` does not match between `=` (`\W`) and end-of-string/whitespace (`\W`). Fixed using negative lookarounds: `(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])` in [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py).
  2. **Root `test_promptshield.py` collection collision**: An older 307-line `test_promptshield.py` exists in the workspace root alongside `tests/test_promptshield.py`, causing plain `pytest` without arguments to fail with `import file mismatch` unless `--import-mode=importlib` is specified.
- Re-running `.\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v` resulted in **11 passed, 0 failed**.

---

## Important Development Decisions

1. **Zero-Build Frontend (`static/`) vs React/Vite**: Because Node.js/npm is unavailable in this environment, the dashboard was built with vanilla HTML/CSS/ES6+ JS served directly by FastAPI, eliminating frontend build steps while keeping zero external runtime dependencies.
2. **SQLite (`sqlite3`) vs External DB**: Used Python stdlib `sqlite3` with JSON-serialized policy/detector payloads and structured audit columns so the entire stack runs standalone with zero external DB setup.
3. **Redact-Before-Cloud Architecture**: `PromptShield.inspect()` and `proxy_chat()` always run PII/secret redaction *before* sending text to `CloudLLMGuard`, ensuring raw credentials and PII are never transmitted to Gemini or OpenAI.
4. **Non-Secret Only Reversible Vault**: `EphemeralPIIVault` explicitly excludes any finding where `is_secret=True` so API keys, tokens, and passwords cannot be unmasked even when `restore_pii_in_response=True` is requested.
5. **Safe Placeholder Substitution**: Replaced Python `str.format()` with explicit token `.replace()` in `_safe_format_placeholder()` to prevent format-string attribute traversal from user-supplied `redaction_format` values.
