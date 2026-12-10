# Security Policy & Architecture Guide — IT Asset Manager v2

## 1. Security Architecture Overview

**IT Asset Manager v2** runs on Python 3.12 (Flask + Gunicorn WSGI), MySQL 8.0 (`PyMySQL` parameterized queries), RapidOCR, `zxing-cpp`, and a single-page HTML5/CSS3/Vanilla JS frontend packaged with Docker Compose.

No software system is 100% immune to attack; this architecture applies defense-in-depth controls aligned with **OWASP Top 10**, **OWASP ASVS**, and **OWASP API Security Top 10** to minimize attack surface, protect credentials, and log suspicious activity.

---

## 2. Authentication, Session & Access Control Policy

### Roles & Least Privilege (RBAC)
1. **`super_admin`**: Full administrative access, record deletion (`assets`, `bills`, `employees`, `audit logs`), bulk Excel asset import (`/api/assets/import/*`), and user/role lifecycle management (`/api/users`). Lockout safeguards prevent deleting or demoting the last active `super_admin`.
2. **`admin`**: Full inventory, employee directory, enrollment agent, scanning, and audit trail read/write/assign access. Explicitly blocked (`HTTP 403`) from all `DELETE` routes, Excel bulk import, and user management.
3. **`user`**: Strictly scoped to their own assigned assets (`build_user_scope_sql`, `user_owns_asset`), matched by linked `employee_id`, employee email, or assignee name. Returns `HTTP 403` on other users' assets, system-wide logs, employee directories, and all mutation endpoints.

### Password & Multi-Factor Authentication (MFA)
- Passwords are stored exclusively as salted hashes (`werkzeug.security.generate_password_hash` — `scrypt` in Werkzeug 3.x). Plain-text passwords are never stored or logged.
- Minimum password policy (`validate_password_strength`): minimum **8 characters** containing both letters and numbers (or **12+ characters**).
- Self-service **Change Password** (`POST /api/auth/change-password`), **Sign Out All Devices** (`POST /api/auth/logout-all`), and RFC 6238 **TOTP 2FA** (`POST /api/auth/mfa/setup`, `/api/auth/mfa/enable`, `/api/auth/mfa/disable`) are available to every user via the **Security & 2FA** modal.

### Session Management & Brute-Force Protection
- Cookies: `HttpOnly=True`, `SameSite=Lax`, and configurable `SESSION_COOKIE_SECURE=true` (recommended behind HTTPS).
- Expiration: **24-hour** absolute lifetime (`SESSION_ABSOLUTE_HOURS`), **8-hour** idle timeout (`SESSION_IDLE_MINUTES=480`).
- Server-Side Invalidation: `users.session_version` increments on password change, role/status modification, MFA change, or `logout-all`, immediately invalidating stale sessions across browsers.
- Brute-Force Lockout: MySQL-backed `login_rate_limits` enforces lockout across all Gunicorn workers after **5 failed attempts within 15 minutes** (`LOGIN_MAX_ATTEMPTS`, `LOGIN_WINDOW_SECONDS`, `LOGIN_LOCKOUT_SECONDS`), returning `HTTP 429` with `Retry-After`.

---

## 3. API, CSRF, CORS & Header Controls

- **CSRF Protection**:
  - Browser HTML `POST /login` validates hidden `_csrf_token`.
  - Cookie-authenticated API mutations (`POST`, `PUT`, `PATCH`, `DELETE`) require a valid session-bound `X-CSRF-Token` header verified via `secrets.compare_digest`.
- **API Keys & Agent Enrollment**:
  - Header-only API authentication (`X-Asset-Key` or `Authorization: Bearer <token>`). URL query parameters (`?key=`) are rejected (`401`).
  - `/agent.sh` and `/agent.ps1` **never expose `ASSET_API_KEY`**. Authenticated admins obtain short-lived (30-minute) HMAC-SHA256 enrollment tokens (`enroll_...` from `GET /api/agent/enrollment-token`) scoped strictly to `POST /api/autodiscover`.
- **Rate Limiting**: Bounded sliding-window rate limiter on `/api/*` (`240 req/min` default, `30 req/min` on expensive OCR/AI/Excel endpoints).
- **CORS**: Cross-origin requests are denied by default; only same-host origins or entries explicitly configured in `ALLOWED_ORIGINS` are permitted (never `*`).
- **HTTP Security Headers**:
  - `Content-Security-Policy`: `default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self';`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN`
  - `Permissions-Policy: camera=(self), microphone=(), geolocation=(), payment=(), usb=()`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin`
  - `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` on dynamic/API responses
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` over HTTPS

---

## 4. File Upload, XML & Database Security

- **Bill & Image Uploads**: Strict 16 MB request limit (`MAX_CONTENT_LENGTH`), `PIL.Image.MAX_IMAGE_PIXELS = 40_000_000`, magic-byte + PIL verification (`%PDF`, JPEG/PNG/WEBP/etc.), randomized `bill_<uuid4>.<ext>` filenames stored outside `static/` inside `data/bills/`, strict `os.path.realpath` containment checks (`sanitize_bill_filename`), and `Content-Security-Policy: sandbox allow-same-origin` on served files.
- **Excel / XML Parsing**: Multi-sheet `.xlsx`/`.xml` uploads use `_safe_parse_xml()` rejecting `<!DOCTYPE` / `<!ENTITY` declarations (XXE/Billion Laughs protection) and enforcing a 25 MB uncompressed XML entry limit.
- **Database**: All SQL queries use `?` parameterized placeholders via `MySQLCursorWrapper`; MySQL binds exclusively to `127.0.0.1:3306`.

---

## 5. Secrets & Key Management

- Never commit `.env`, `data/.secret_key`, or `certs/*.pem` to Git (enforced in `.gitignore` and `.dockerignore`).
- Restrict `.env` and `data/.secret_key` permissions to `0600`.
- Rotate secrets (`SECRET_KEY`, `ASSET_API_KEY`, `MYSQL_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `ADMIN_PASSWORD`) immediately if exposure is suspected, and maintain separate credentials per environment (dev, staging, production).

---

## 6. Ubuntu 22.04 / 24.04 Host Hardening & Production TLS Checklist

Execute host-level firewall and SSH changes carefully during maintenance windows after verifying active SSH key access:

1. **TLS Reverse Proxy (Nginx / Caddy + Let's Encrypt)**:
   - Serve the app only over HTTPS (`TLSv1.2`, `TLSv1.3` preferred) via reverse proxy terminating TLS and forwarding `X-Forwarded-Proto: https` and `X-Forwarded-For` from trusted loopback/private IPs (`TRUSTED_PROXIES`).
   - Enable `SESSION_COOKIE_SECURE=true` in `.env` once HTTPS is active.
2. **Firewall (UFW)**:
   - Allow `22/tcp` (ideally restricted by admin IP), `80/tcp`, and `443/tcp`. Keep `3306/tcp` and direct `5000/tcp` blocked externally.
3. **SSH & Brute-Force (sshd + Fail2ban)**:
   - Configure `PermitRootLogin no`, verify SSH public key authentication works cleanly, then set `PasswordAuthentication no`.
   - Enable `fail2ban` jails for `sshd` and Nginx/Gunicorn `LOGIN_FAILED` / `LOGIN_LOCKOUT_BLOCKED` log events.
4. **Centralized Logging & Monitoring**:
   - Ship container logs (`it_asset_manager.security` logger) to Wazuh, Loki/Grafana, or syslog-ng for alerting on `LOGIN_LOCKOUT_BLOCKED`, `CSRF validation failed`, `Forbidden`, and `USER_UPDATED`/`USER_DELETED` events.
5. **Automated Encrypted Backups**:
   - Schedule `scripts/backup_db.sh` via cron (`BACKUP_PASSPHRASE` set in root-only `/etc/asset-manager-backup.env`) with offsite sync and periodic restore verification drills.

---

## 7. Incident Response & Reporting

If a credential, API key, or session token is suspected compromised:
1. Trigger **Sign Out All Devices** (`POST /api/auth/logout-all`) or disable the affected user in **Users & Roles**.
2. Rotate `SECRET_KEY`, `ASSET_API_KEY`, and/or `MYSQL_PASSWORD` in `.env` and recreate containers (`docker compose up -d --force-recreate`).
3. Review `security` logs and MySQL `asset_logs` for unauthorized actions, then verify database backups before recovery.

