# Security Audit & Hardening Report — IT Asset Manager v2

**Date:** 2026-12-08  
**Scope:** Full-stack security audit and remediation covering application backend (`app.py`, `ai_engine.py`, `hardware_detector.py`), frontend (`templates/*.html`, `static/app.js`), Docker configuration (`docker-compose.yml`, `Dockerfile`, `.env.example`), authentication/RBAC, file uploads, and API endpoints.

---

## 1. Technology Stack Analyzed

- **Backend:** Python 3.12, Flask 3.x, Gunicorn 24.1.1 (multi-worker WSGI), `PyMySQL` 1.2.3, `Werkzeug` (`scrypt`/`pbkdf2` password hashing), `Pillow`, `RapidOCR` (`onnxruntime`), `zxing-cpp`, `XlsxWriter`.
- **Database:** MySQL 8.0 (`it-asset-manager-db` container) with tables: `assets`, `employees`, `users`, `asset_logs`, `login_rate_limits`.
- **Frontend:** Vanilla ES6+ JavaScript (`static/app.js`), Jinja2 HTML templates (`templates/login.html`, `templates/index.html`), custom CSS (`static/app.css`), vendored `static/html5-qrcode.min.js`.
- **Deployment / Runtime:** Docker Compose (`mysql` + `it-asset-manager` services) with bind-mounted application code and `data/bills` volume.

---

## 2. Vulnerabilities Identified & Remediated

| ID | Severity | Vulnerability / Finding | Location | Remediation Implemented |
|----|----------|-------------------------|----------|-------------------------|
| **SEC-01** | **Critical** | Unauthenticated `/agent.sh` and `/agent.ps1` embedded long-lived `ASSET_API_KEY` (`admin` privilege) directly in plain-text HTTP responses. | `app.py` (`/agent.sh`, `/agent.ps1`) | Removed `ASSET_API_KEY` from unauthenticated script endpoints (`KEY=""`). Added `@require_admin` `GET /api/agent/enrollment-token` issuing short-lived (30m) HMAC-SHA256 `enroll_` tokens scoped strictly to `POST /api/autodiscover`. |
| **SEC-02** | **Critical** | Hardcoded static fallback `SECRET_KEY` and default `ADMIN_PASSWORD` in source code, `.env.example`, and `docker-compose.yml`. | `app.py:86,95`, `docker-compose.yml`, `.env.example` | Removed all hardcoded secrets/passwords. Added `_load_or_create_secret_key()` generating a `0o600` 256-bit random key in `data/.secret_key` when env is unset; bootstrap Super Admin generates random secret if `ADMIN_PASSWORD` is unset. Cleaned `.env.example` and `docker-compose.yml` (`${VAR:?...}`); set `.env` to `0600`. |
| **SEC-03** | **High** | Container ran as root (`user: "0:0"` in `docker-compose.yml`), MySQL port `3306` bound on all interfaces (`0.0.0.0:3306`), and no capability dropping / resource limits. | `docker-compose.yml` | Set `user: "1000:1000"` (`appuser`), `no-new-privileges:true`, `cap_drop: [ALL]`, `pids_limit: 256`, CPU/RAM limits, read-only code mounts (`:ro`), noexec/nosuid `/tmp` tmpfs, and restricted MySQL binding strictly to `127.0.0.1:3306`. |
| **SEC-04** | **High** | Missing CSRF token verification on `/login` HTML POST and cookie-authenticated `/api/*` mutations (`POST`, `PUT`, `PATCH`, `DELETE`). | `app.py`, `templates/login.html`, `templates/index.html`, `static/app.js` | Implemented per-session cryptographic `_csrf_token`, hidden `_csrf_token` on login form, `meta[name="csrf-token"]` / `X-CSRF-Token` validation on all browser mutations, and automatic header injection across `api()` and multipart `fetch()` uploads. |
| **SEC-05** | **High** | No brute-force lockout or API rate limiting, allowing unlimited credential guessing and expensive OCR/upload flooding. | `app.py` (`/login`, `before_request`) | Added MySQL-backed `login_rate_limits` lockout (5 failed attempts / 15m -> `HTTP 429` + `Retry-After`) synchronized across Gunicorn workers, plus bounded sliding-window API rate limiting (`240 req/min`, `30 req/min` on AI/OCR/Upload). |
| **SEC-06** | **High** | Trusting `X-Forwarded-Proto`, `X-Forwarded-For`, and `CF-Connecting-IP` from arbitrary remote peers allowed HTTPS check and audit IP spoofing. | `app.py` (`is_secure_connection`, `get_client_ip`) | Restricted forwarding header trust via `_is_trusted_proxy()` strictly to loopback/private proxies or explicit `TRUSTED_PROXIES`. |
| **SEC-07** | **High** | `Content-Security-Policy` allowed `'unsafe-eval'`, third-party `unpkg.com` script fallback existed in `index.html`, and dynamic `onclick` attributes interpolated HTML-escaped strings inside JS string literals (attribute DOM XSS risk). | `app.py`, `templates/index.html`, `static/app.js` | Removed `'unsafe-eval'`, added `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'self'`, `form-action 'self'`, `Permissions-Policy`, `COOP`, `CORP`, `Cache-Control: no-store`. Removed `unpkg.com` CDN script tag. Refactored inline `onclick` parameters in `app.js` to use `data-*` attributes and `this.dataset.*`. |
| **SEC-08** | **High** | Long-lived API keys accepted via URL `?key=` query string (logged in HTTP access logs and referrer/history). | `app.py` (`_extract_api_token`) | Disabled `?key=` query parameter authentication; API keys and enrollment tokens are accepted only via `X-Asset-Key` or `Authorization: Bearer` headers. |
| **SEC-09** | **Medium** | Weak password policy (`min 4 chars`), no MFA support, 7-day session lifetime without idle timeout, and no server-side session revocation on password/role change. | `app.py`, `templates/index.html`, `templates/login.html`, `static/app.js` | Enforced strong password policy (8+ chars with letters & numbers), 24h absolute / 8h idle timeout, DB-backed `users.session_version` verification, self-service password change, `logout-all`, and RFC 6238 TOTP MFA (`#accountSecurityModal`). |
| **SEC-10** | **Medium** | Session fallback bug if deleted `user_id` failed DB lookup; raw DB exception string leaked in `/api/health`. | `app.py` (`get_current_user_context`, `health_check`) | Invalidated session immediately whenever session `user_id` is absent/inactive in MySQL; masked raw exception details in `/api/health` responses (`error='Database connectivity check failed'`). |
| **SEC-11** | **Medium** | `.xlsx`/`.xml` parser used `ET.fromstring()` without entity/doctype or uncompressed XML size guards; served bill files lacked sandbox CSP; no explicit image pixel limit or cross-origin policy. | `ai_engine.py`, `app.py` | Added `_safe_parse_xml()` / `_safe_read_zip_xml()` rejecting `<!DOCTYPE`/`<!ENTITY` declarations and >25 MB XML entries; set `Image.MAX_IMAGE_PIXELS = 40_000_000`; added sandbox CSP on served bills; enforced strict same-origin / `ALLOWED_ORIGINS` CORS checks. |

---

## 3. Files Created or Modified

- **Modified:**
  - `app.py` — Secret loading, trusted proxy check, CSRF, rate limiting, brute-force lockout, TOTP MFA, password policy, `session_version`, scoped enrollment tokens, header hardening, CORS enforcement, bill sandbox CSP, security logging.
  - `ai_engine.py` — `_safe_parse_xml()`, `_safe_read_zip_xml()`, XXE & ZIP/XML bomb protections.
  - `templates/login.html` — Hidden `_csrf_token`, 2-step TOTP MFA input view.
  - `templates/index.html` — CSRF meta/global injection, removed external `unpkg.com` fallback, added **Security & 2FA** (`#accountSecurityModal`), bumped `app.js?v=2.7`.
  - `static/app.js` — `getCsrfToken()` across all API/fetch requests, `data-*` attribute XSS fixes, scoped enrollment token retrieval for Remote Agent modal, Account Security & MFA UI handlers.
  - `docker-compose.yml` — Non-root execution (`1000:1000`), `no-new-privileges`, `cap_drop: ALL`, `pids_limit`, resource caps, `127.0.0.1:3306` MySQL binding, `:ro` code mounts, removal of fallback passwords.
  - `.env.example`, `.gitignore`, `.dockerignore` — Removed default credentials, restricted secret artifacts, added `backups/` and `data/.secret_key` exclusions.
- **Created:**
  - `scripts/backup_db.sh` — Database dump (`mysqldump`) + `data/` backup script with optional AES-256-CBC encryption (`BACKUP_PASSPHRASE`) and 14-day retention.
  - `SECURITY.md` — Security policies, RBAC, TLS/Ubuntu host hardening, and incident response guide.
  - `SECURITY_AUDIT_REPORT.md` — This audit findings and verification report.

---

## 4. Verification & Test Results

All tests were executed locally against the workspace Flask application, MySQL 8.0 database, and recreated Docker containers after the final code changes:

1. **Syntax Checks:**
   - `.venv/bin/python -m py_compile app.py ai_engine.py hardware_detector.py` — **Passed**
   - `node --check static/app.js` — **Passed**
2. **Automated Security Verification Suite (`ALL_SECURITY_AUDIT_TESTS_PASSED`):**
   - Verified zero hardcoded secret/password fallbacks remain in `app.py`, `.env.example`, `docker-compose.yml`.
   - Verified unauthenticated `GET /agent.sh` and `GET /agent.ps1` contain empty keys and never expose `ASSET_API_KEY`; verified `?key=` query auth returns `401`.
   - Verified scoped `enroll_...` tokens authenticate `POST /api/autodiscover` (`200`) and are rejected on `/api/assets` (`401`).
   - Verified HTTP security headers (`Content-Security-Policy` without `'unsafe-eval'` and with `object-src 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Permissions-Policy`, `COOP`, `Cache-Control: no-store`).
   - Verified untrusted proxy header spoofing (`REMOTE_ADDR=8.8.8.8` + `X-Forwarded-Proto: https` + `X-Forwarded-For: 127.0.0.1`) did not spoof `is_secure_connection()` or `get_client_ip()`.
   - Verified CSRF enforcement (`403`) on missing `_csrf_token` (`/login` HTML POST) and missing `X-CSRF-Token` (`/api/assets` POST).
   - Verified cross-origin `Origin: https://evil.attacker` blocked (`403`) on `OPTIONS` and `GET /api/*`.
   - Verified brute-force lockout triggered `HTTP 429` after 5 failed login attempts.
   - Verified password policy (`400` on `1234`), TOTP MFA setup + QR generation + live 6-digit verification, two-step MFA login enforcement, `session_version` invalidation of older sessions upon MFA enable and password change (`401`).
   - Verified `<!DOCTYPE` / `<!ENTITY` XXE payload rejected (`400`) on Excel/XML upload and bill path traversal rejected (`404`).
3. **Live Hardened Container Verification:**
   - Recreated Docker Compose services cleanly: `it-asset-manager` (`healthy`, running as `uid=1000(appuser) gid=1000(appgroup)`) and `it-asset-manager-db` (`healthy`, bound exclusively to `127.0.0.1:3306`).
   - Verified live HTTP endpoints: `GET /api/health` (`healthy`), `GET /login` (`200`), `GET /static/app.js?v=2.7` (`200`), `GET /agent.sh` (`200`).

---

## 5. Remaining Risks & Manual Actions Required

1. **HTTPS Termination in Production**: Local LAN currently runs over HTTP for local discovery/camera testing (`ALLOW_LOCAL_IP=true`). Before exposing on a public domain, terminate TLS 1.2/1.3 via Nginx/Caddy (or mount valid certs in `certs/`) and set `SESSION_COOKIE_SECURE=true` and `TRUSTED_PROXIES` in `.env`.
2. **Inline `script-src 'unsafe-inline'` in CSP**: Removing `'unsafe-eval'` significantly hardened CSP, while `'unsafe-inline'` remains temporarily required for existing inline `onclick=` attributes across SPA templates. Future migration of all `onclick=` handlers to event listeners will allow enforcing strict nonce-based CSP (`script-src 'self' 'nonce-...'`).
3. **Host OS Hardening & Credential Rotation**:
   - Rotate existing development `.env` credentials (`ADMIN_PASSWORD`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `SECRET_KEY`, `ASSET_API_KEY`) before production go-live.
   - Apply Ubuntu UFW rules (`ufw allow 22,80,443/tcp`), SSH key-only access (`PermitRootLogin no`), `fail2ban`, `unattended-upgrades`, and cron scheduling for `scripts/backup_db.sh` directly on the production host with operator approval.
4. **External Dependency / Container CVE Scanning**: Run `trivy image it-asset-manager:latest` and `pip-audit` in CI/CD before production release (neither `trivy` nor `pip-audit` was run locally in this session).

