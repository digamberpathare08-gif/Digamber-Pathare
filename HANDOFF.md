# Developer Handoff — PromptShield

This document provides everything an incoming engineer needs to understand, run, troubleshoot, and extend **PromptShield**.

---

## 1. Current State Summary

- **Core backend & UI**: Fully implemented under `promptshield/` and `static/`.
- **Test status**: All **12 tests** in [tests/test_promptshield.py](file:///d:/User%20profile/D50/Digamber/tests/test_promptshield.py) pass when run with:
  ```powershell
  .\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v
  ```
- **Live server status**: Tested via `FastAPI TestClient`; live `uvicorn` process is not running in the background and live Gemini/OpenAI API keys have not been tested against external endpoints (Cloud LLM behavior is verified via `httpx.MockTransport`).

---

## 2. Known Bugs & Limitations (Verified in Actual Codebase)

1. **Plain `pytest` fails with `import file mismatch` (`test_promptshield.py` duplicate)**
   - **Cause**: Both `d:\User profile\D50\Digamber\test_promptshield.py` (an older 307-line copy) and `d:\User profile\D50\Digamber\tests\test_promptshield.py` (the active 430-line suite) exist simultaneously.
   - **Workaround**: Run `.\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v`.
   - **Permanent Fix**: Delete the stale root `test_promptshield.py` (after confirming you don't need it) and/or add `pyproject.toml` with `[tool.pytest.ini_options] testpaths = ["tests"]`.

2. **`PolicyConfig.allowed_topics` is not enforced in local-only mode**
   - **Where**: [policies.py](file:///d:/User%20profile/D50/Digamber/promptshield/policies.py) (`PolicyEngine.evaluate_text`) vs [llm_guard.py](file:///d:/User%20profile/D50/Digamber/promptshield/llm_guard.py) (`_build_judge_prompt`).
   - **Impact**: `blocked_topics` works locally and in Cloud LLM mode, whereas `allowed_topics` (e.g., in `customer-support`) only guides the Cloud LLM judge when an API key is configured.

3. **Eager SQLite initialization on module import (`data/promptshield.db`)**
   - **Where**: `app = create_app()` at the bottom of [app.py](file:///d:/User%20profile/D50/Digamber/promptshield/app.py).
   - **Impact**: Importing `promptshield.app` immediately runs `PromptShield()` and creates/writes `data/promptshield.db` using `ShieldConfig.from_env()`.

4. **Single-process in-memory Rate Limiter & PII Vault**
   - **Where**: `SlidingWindowRateLimiter` in [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py) and `EphemeralPIIVault` in [redactor.py](file:///d:/User%20profile/D50/Digamber/promptshield/redactor.py).
   - **Impact**: State is not shared across multiple Uvicorn workers (`--workers > 1`), and `SlidingWindowRateLimiter._hits` retains empty `deque` keys for past client IPs until process restart.

5. **SSRF check does not resolve DNS hostnames**
   - **Where**: `validate_llm_base_url()` in [security.py](file:///d:/User%20profile/D50/Digamber/promptshield/security.py).
   - **Impact**: Blocks `http://`, metadata hostnames, `.internal`/`.local` suffixes, and literal private/loopback/link-local IPs, but does not perform DNS resolution (`socket.getaddrinfo`) to prevent DNS rebinding.

6. **API-only features not yet exposed in Web UI**
   - `GET /api/v1/policies/{id}/export`, `POST /api/v1/policies/import`, `ShieldRequest.base_url`, `ShieldRequest.reversible`, and `ProxyChatRequest.restore_pii_in_response` work in the REST API and Python SDK, but have no UI controls in [static/index.html](file:///d:/User%20profile/D50/Digamber/static/index.html) yet.

7. **Starlette TestClient Deprecation Warning**
   - Running tests logs `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated; install httpx2 instead.` from FastAPI `0.165.2` / Starlette `1.10.0`.

---

## 3. How to Run & Verify

### Start Server & Web Console
```powershell
.\.venv\Scripts\python.exe main.py
```
- Dashboard: `http://127.0.0.1:8000/`
- OpenAPI Docs: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/health`

### Run Tests
```powershell
.\.venv\Scripts\python.exe -m pytest tests\test_promptshield.py --import-mode=importlib -v
```

### Key Environment Variables (`.env`)
- `GEMINI_API_KEY` / `OPENAI_API_KEY` / `OPENAI_BASE_URL`: Enable Cloud LLM classification & `/api/v1/proxy/chat`.
- `PROMPTSHIELD_API_KEY` / `PROMPTSHIELD_ADMIN_API_KEY`: Enforce `X-API-Key` / `X-Admin-Key` authentication.
- `PROMPTSHIELD_RATE_LIMIT_RPM`: Requests/min per IP (default `120`).
- `PROMPTSHIELD_ALLOW_LOCAL_LLM_URLS`: Set `true` only if pointing `base_url` to local Ollama/vLLM (`http://127.0.0.1:...`).

---

## 4. Recommended Next Steps

1. Remove the stale root `test_promptshield.py` file and add `pyproject.toml` (`[tool.pytest.ini_options] testpaths = ["tests"]`) so plain `pytest` works out of the box.
2. Delete/recreate `data/promptshield.db` if upgrading from a pre-hash-chain schema, and move `PromptShield()` initialization in `promptshield/app.py` to FastAPI `lifespan`.
3. Add UI controls in `static/` for Policy JSON Export/Import, `base_url` override, and reversible PII vault testing.
4. Run a manual smoke test against live Gemini (`GEMINI_API_KEY`) and OpenAI (`OPENAI_API_KEY`) endpoints, plus browser verification of `static/app.js`.
5. Add DNS-resolution SSRF checks and periodic pruning of `SlidingWindowRateLimiter._hits` before production deployment.
