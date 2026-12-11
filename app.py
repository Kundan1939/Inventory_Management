import base64
import gzip
import hashlib
import hmac
import html as html_lib
import io
import logging
import os
import queue
import re
import secrets
import ssl
import struct
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from functools import wraps
import json
import ipaddress
import numpy as np
import pymysql
import pymysql.cursors
from pymysql.err import IntegrityError as MySqlIntegrityError
from pymysql.err import OperationalError as MySqlOperationalError
import xlsxwriter
import zxingcpp
from flask import (
    Flask,
    Response,
    g,
    has_request_context,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
    send_file,
    send_from_directory,
    session,
    stream_with_context,
)
from werkzeug.security import check_password_hash, generate_password_hash
from PIL import Image, ImageEnhance, ImageOps
from rapidocr_onnxruntime import RapidOCR

Image.MAX_IMAGE_PIXELS = 40_000_000  # Guard against decompression-bomb image uploads

logger = logging.getLogger(__name__)
security_logger = logging.getLogger('it_asset_manager.security')
if not security_logger.handlers:
    logging.basicConfig(level=logging.INFO, format='%(asctime)s [%(levelname)s] %(name)s: %(message)s')

DB_INTEGRITY_ERRORS = (MySqlIntegrityError,)

import ai_engine as ai
import hardware_detector as hd

def _ensure_dir_safe(path: str, mode: int | None = None) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        if mode is not None:
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        return True
    except OSError as dir_err:
        logger.warning(f"Directory init skipped for {path} (uid={os.getuid()}): {dir_err}")
        return False


def _is_dir_writable(path: str) -> bool:
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        probe = os.path.join(path, f'.write_probe_{os.getpid()}_{secrets.token_hex(4)}')
        with open(probe, 'wb') as f:
            f.write(b'ok')
        os.remove(probe)
        return True
    except OSError:
        return False


BASE = os.path.dirname(os.path.abspath(__file__))
BILLS_DIR = os.path.join(BASE, 'data', 'bills')
_ensure_dir_safe(BILLS_DIR)
BACKUPS_DIR = os.path.join(BASE, 'data', 'backups')
_FALLBACK_BACKUPS_DIR = os.path.join(tempfile.gettempdir(), 'itam_backups')
_ensure_dir_safe(BACKUPS_DIR, mode=0o700)
BRANDING_DIR = os.path.join(BASE, 'data', 'branding')
_ensure_dir_safe(BRANDING_DIR)


def _get_backups_dir() -> tuple[str, bool, str]:
    """Returns writable backup directory; falls back to /tmp/itam_backups if host ./data/backups lacks UID 1000 permission."""
    if _is_dir_writable(BACKUPS_DIR):
        try:
            os.chmod(BACKUPS_DIR, 0o700)
        except OSError:
            pass
        return BACKUPS_DIR, False, ''
    _ensure_dir_safe(_FALLBACK_BACKUPS_DIR, mode=0o700)
    warn = (
        f"Host volume {BACKUPS_DIR} is not writable by UID {os.getuid()} (using temporary {_FALLBACK_BACKUPS_DIR}). "
        f"Run 'chown -R 1000:1000 ./data' on host or restart via 'docker compose up -d' so backups persist."
    )
    return _FALLBACK_BACKUPS_DIR, True, warn

ALLOWED_BILL_EXTS = {'.jpg', '.jpeg', '.png', '.webp', '.gif', '.bmp', '.tiff', '.tif', '.pdf'}
BILL_MIME_BY_EXT = {
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.gif': 'image/gif',
    '.bmp': 'image/bmp',
    '.tiff': 'image/tiff',
    '.tif': 'image/tiff',
    '.pdf': 'application/pdf',
}

# OCR engine instance for server-side label & barcode processing
ocr_engine = None

def get_ocr_engine():
    global ocr_engine
    if ocr_engine is None:
        ocr_engine = RapidOCR()
    return ocr_engine

# Load .env if present and environment variable not already set
env_path = os.path.join(BASE, '.env')
if os.path.exists(env_path):
    with open(env_path, 'r') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#') and '=' in line:
                k, v = line.split('=', 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k not in os.environ:
                    os.environ[k] = v

def _load_or_create_secret_key() -> str:
    env_secret = (os.getenv('SECRET_KEY') or os.getenv('FLASK_SECRET_KEY') or '').strip()
    if env_secret:
        return env_secret
    data_dir = os.path.join(BASE, 'data')
    os.makedirs(data_dir, exist_ok=True)
    secret_file = os.path.join(data_dir, '.secret_key')
    if os.path.isfile(secret_file):
        try:
            with open(secret_file, 'r') as sf:
                val = sf.read().strip()
                if len(val) >= 32:
                    return val
        except Exception:
            pass
    generated = secrets.token_hex(32)
    try:
        fd = os.open(secret_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as sf:
            sf.write(generated)
    except Exception:
        pass
    return generated

def _derive_enc_keys(salt: bytes):
    secret_bytes = (app.secret_key or '').encode('utf-8')
    enc_key = hashlib.sha256(b'itam-enc-v1:' + secret_bytes + salt).digest()
    mac_key = hashlib.sha256(b'itam-mac-v1:' + secret_bytes + salt).digest()
    return enc_key, mac_key

def _encrypt_secret(plaintext: str) -> str:
    val = str(plaintext or '')
    if not val:
        return ''
    if val.startswith('enc:v1:'):
        return val
    salt = secrets.token_bytes(16)
    enc_key, mac_key = _derive_enc_keys(salt)
    pt_bytes = val.encode('utf-8')
    keystream = bytearray()
    blk_idx = 0
    while len(keystream) < len(pt_bytes):
        keystream.extend(hmac.new(enc_key, struct.pack('>I', blk_idx), hashlib.sha256).digest())
        blk_idx += 1
    ct = bytes(a ^ b for a, b in zip(pt_bytes, keystream[:len(pt_bytes)]))
    tag = hmac.new(mac_key, b'v1' + salt + ct, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(salt + ct + tag).decode('ascii').rstrip('=')
    return f'enc:v1:{blob}'

def _decrypt_secret(ciphertext: str) -> str:
    val = str(ciphertext or '')
    if not val:
        return ''
    if not val.startswith('enc:v1:'):
        return val
    try:
        raw_b64 = val[len('enc:v1:'):]
        raw_b64 += '=' * ((4 - len(raw_b64) % 4) % 4)
        blob = base64.urlsafe_b64decode(raw_b64.encode('ascii'))
        if len(blob) < 48:
            return ''
        salt, ct, tag = blob[:16], blob[16:-32], blob[-32:]
        enc_key, mac_key = _derive_enc_keys(salt)
        expected_tag = hmac.new(mac_key, b'v1' + salt + ct, hashlib.sha256).digest()
        if not secrets.compare_digest(tag, expected_tag):
            return ''
        keystream = bytearray()
        blk_idx = 0
        while len(keystream) < len(ct):
            keystream.extend(hmac.new(enc_key, struct.pack('>I', blk_idx), hashlib.sha256).digest())
            blk_idx += 1
        pt = bytes(a ^ b for a, b in zip(ct, keystream[:len(ct)]))
        return pt.decode('utf-8')
    except Exception:
        return ''


app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16 MB limit for high-res phone camera photos
app.secret_key = _load_or_create_secret_key()
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.getenv('SESSION_COOKIE_SECURE', 'true').lower() in ('true', '1', 'yes')
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=int(os.getenv('SESSION_ABSOLUTE_HOURS', '24')))
SESSION_IDLE_SECONDS = int(os.getenv('SESSION_IDLE_MINUTES', '480')) * 60

VALID_ROLES = ('super_admin', 'admin', 'user')

def get_admin_credentials():
    username = (os.getenv('ADMIN_USERNAME') or os.getenv('ADMIN_USER') or 'admin').strip()
    password = (os.getenv('ADMIN_PASSWORD') or '').strip()
    return username, password

def verify_admin_login(username, password) -> bool:
    admin_user, admin_pass = get_admin_credentials()
    if not username or not password or not admin_pass:
        return False
    user_ok = secrets.compare_digest(username.strip().lower(), admin_user.lower())
    pass_ok = secrets.compare_digest(password.strip(), admin_pass)
    return user_ok and pass_ok

def validate_password_strength(password: str):
    """Validates minimum password length and complexity (returns error message or None)."""
    pwd = str(password or '')
    if len(pwd) < 8:
        return 'Password must be at least 8 characters long'
    if len(pwd) > 128:
        return 'Password must not exceed 128 characters'
    has_letter = any(c.isalpha() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    if len(pwd) < 12 and not (has_letter and has_digit):
        return 'Password must include both letters and numbers (or be at least 12 characters)'
    return None

# ------------------------------------------------------------------
# Pure-Python RFC 6238 TOTP Multi-Factor Authentication (MFA)
# ------------------------------------------------------------------
def _generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')

def _totp_at(secret_b32: str, counter: int) -> str:
    padded = secret_b32.strip().upper().replace(' ', '')
    padded += '=' * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack('>Q', counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % 1_000_000).zfill(6)

def _verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    ok, _ = _verify_totp_with_replay_guard(secret_b32, code, last_used_step=None, window=window)
    return ok

def _verify_totp_with_replay_guard(secret_b32: str, code: str, last_used_step=None, window: int = 1):
    """Verifies TOTP and blocks replaying an already-used 30s time step."""
    clean_code = re.sub(r'\s+', '', str(code or ''))
    plain_secret = _decrypt_secret(secret_b32)
    if not re.fullmatch(r'\d{6}', clean_code) or not plain_secret:
        return False, None
    now_step = int(time.time() // 30)
    last_step_int = None
    try:
        if last_used_step is not None and str(last_used_step).strip() != '':
            last_step_int = int(last_used_step)
    except Exception:
        last_step_int = None
    for drift in range(-window, window + 1):
        cand_step = now_step + drift
        if last_step_int is not None and cand_step <= last_step_int:
            continue
        try:
            expected = _totp_at(plain_secret, cand_step)
            if secrets.compare_digest(clean_code, expected):
                return True, cand_step
        except Exception:
            return False, None
    return False, None

def _build_totp_qr_data_uri(otpauth_uri: str) -> str:
    try:
        bc = zxingcpp.create_barcode(otpauth_uri, zxingcpp.BarcodeFormat.QRCode)
        arr = np.asarray(zxingcpp.write_barcode_to_image(bc, scale=5))
        img = Image.fromarray(arr).convert('RGB')
        bg = Image.new('RGB', (img.width + 24, img.height + 24), 'white')
        bg.paste(img, (12, 12))
        buf = io.BytesIO()
        bg.save(buf, format='PNG')
        return 'data:image/png;base64,' + base64.b64encode(buf.getvalue()).decode('ascii')
    except Exception:
        return ''

# ------------------------------------------------------------------
# CSRF Protection & Short-Lived Scoped Agent Enrollment Tokens
# ------------------------------------------------------------------
def get_csrf_token() -> str:
    tok = session.get('_csrf_token')
    if not tok:
        tok = secrets.token_urlsafe(32)
        session['_csrf_token'] = tok
    return tok

def _verify_csrf_token(provided: str) -> bool:
    expected = session.get('_csrf_token') or ''
    if not expected or not provided:
        return False
    return secrets.compare_digest(str(provided).strip(), expected)

def create_enrollment_token(ttl_seconds: int = 1800) -> str:
    exp = int(time.time()) + ttl_seconds
    nonce = secrets.token_hex(8)
    payload = f"{exp}:{nonce}".encode('ascii')
    b64 = base64.urlsafe_b64encode(payload).decode('ascii').rstrip('=')
    sig = hmac.new(app.secret_key.encode('utf-8'), b64.encode('ascii'), hashlib.sha256).hexdigest()[:32]
    return f"enroll_{b64}.{sig}"

_SHORT_ENROLL_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'
_SHORT_ENROLL_CODE_RE = re.compile(r'^[A-Za-z0-9]{4,16}$')

def create_short_enroll_code(token: str, ttl_seconds: int = 1800) -> str:
    """Stores a short 6-char enrollment code in MySQL system_settings mapped to a scoped token."""
    code = ''.join(secrets.choice(_SHORT_ENROLL_ALPHABET) for _ in range(6))
    now_ts = int(time.time())
    exp_ts = now_ts + max(60, int(ttl_seconds or 1800))
    try:
        with connect() as db:
            cur_map = _get_system_setting(db, 'enrollment_short_codes', {}) or {}
            if not isinstance(cur_map, dict):
                cur_map = {}
            cleaned = {
                k: v for k, v in cur_map.items()
                if isinstance(v, dict) and int(v.get('exp') or 0) >= now_ts and v.get('token')
            }
            if len(cleaned) >= 100:
                oldest = sorted(cleaned.items(), key=lambda kv: int(kv[1].get('exp') or 0))
                cleaned = dict(oldest[-80:])
            while code in cleaned:
                code = ''.join(secrets.choice(_SHORT_ENROLL_ALPHABET) for _ in range(6))
            cleaned[code] = {'token': token, 'exp': exp_ts}
            _set_system_setting(db, 'enrollment_short_codes', cleaned)
        return code
    except Exception as exc:
        logger.warning(f"Could not store short enrollment code: {exc}")
        return ''

def resolve_short_enroll_code(code: str) -> str:
    """Resolves a short enrollment code from shared storage into an active scoped token."""
    c = str(code or '').strip()
    if not _SHORT_ENROLL_CODE_RE.match(c):
        return ''
    now_ts = int(time.time())
    try:
        with connect() as db:
            cur_map = _get_system_setting(db, 'enrollment_short_codes', {}) or {}
            entry = cur_map.get(c) if isinstance(cur_map, dict) else None
            if not isinstance(entry, dict):
                return ''
            if int(entry.get('exp') or 0) < now_ts:
                return ''
            tok = str(entry.get('token') or '').strip()
            return tok if verify_enrollment_token(tok) else ''
    except Exception:
        return ''

def verify_enrollment_token(token: str) -> bool:
    t = str(token or '').strip()
    if not t.startswith('enroll_') or '.' not in t:
        return False
    try:
        body = t[len('enroll_'):]
        b64, sig = body.split('.', 1)
        expected_sig = hmac.new(app.secret_key.encode('utf-8'), b64.encode('ascii'), hashlib.sha256).hexdigest()[:32]
        if not secrets.compare_digest(sig, expected_sig):
            return False
        padded = b64 + '=' * ((4 - len(b64) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode('ascii')).decode('ascii')
        exp_str, _ = decoded.split(':', 1)
        return int(exp_str) >= int(time.time())
    except Exception:
        return False

def create_password_setup_token(user_id: int, session_version: int = 1, ttl_seconds: int = 7 * 86400) -> str:
    """Creates a signed single-use password-setup token bound to user_id and session_version."""
    exp = int(time.time()) + max(300, int(ttl_seconds or 7 * 86400))
    nonce = secrets.token_hex(6)
    payload = f"{int(user_id)}:{int(session_version)}:{exp}:{nonce}".encode('ascii')
    b64 = base64.urlsafe_b64encode(payload).decode('ascii').rstrip('=')
    sig = hmac.new(app.secret_key.encode('utf-8'), f"pwsetup:{b64}".encode('ascii'), hashlib.sha256).hexdigest()[:32]
    return f"pw_{b64}.{sig}"

def verify_password_setup_token(token: str):
    """Validates a password-setup token and returns (user_id, session_version) if valid and unexpired, else None."""
    t = str(token or '').strip()
    if not t.startswith('pw_') or '.' not in t:
        return None
    try:
        b64, sig = t[len('pw_'):].split('.', 1)
        expected_sig = hmac.new(app.secret_key.encode('utf-8'), f"pwsetup:{b64}".encode('ascii'), hashlib.sha256).hexdigest()[:32]
        if not secrets.compare_digest(sig, expected_sig):
            return None
        padded = b64 + '=' * ((4 - len(b64) % 4) % 4)
        decoded = base64.urlsafe_b64decode(padded.encode('ascii')).decode('ascii')
        uid_s, sv_s, exp_s, _ = decoded.split(':', 3)
        if int(exp_s) < int(time.time()):
            return None
        return int(uid_s), int(sv_s)
    except Exception:
        return None

# ------------------------------------------------------------------
# Bounded Sliding-Window API Rate Limiter
# ------------------------------------------------------------------
_rate_lock = threading.Lock()
_rate_buckets = defaultdict(deque)
_EXPENSIVE_RATE_PATHS = (
    '/api/scan/image',
    '/api/bills/analyze',
    '/api/assets/import/upload',
    '/api/employees/upload',
    '/api/auth/change-password',
)

def _check_rate_limit(bucket_key: str, limit: int, window_sec: int):
    now_ts = time.monotonic()
    cutoff = now_ts - window_sec
    with _rate_lock:
        if len(_rate_buckets) > 10000:
            _rate_buckets.clear()
        dq = _rate_buckets[bucket_key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(dq[0] + window_sec - now_ts))
            return False, 0, retry_after
        dq.append(now_ts)
        return True, max(0, limit - len(dq)), 0

def authenticate_user_credentials(identifier: str, password: str):
    """
    Authenticates against the `users` table (username or email), falling back
    to default env Super Admin credentials if no DB user record exists yet.
    Returns user dict on success, or None.
    """
    ident = (identifier or '').strip()
    pwd = (password or '').strip()
    if not ident or not pwd:
        return None
    db_empty = False
    try:
        with connect() as db:
            row = db.execute(
                '''SELECT u.* FROM users u
                   LEFT JOIN employees e ON e.id = u.employee_id
                   WHERE LOWER(u.username)=LOWER(?)
                      OR (u.email IS NOT NULL AND u.email != '' AND LOWER(u.email)=LOWER(?))
                      OR (e.email IS NOT NULL AND e.email != '' AND LOWER(e.email)=LOWER(?))
                   LIMIT 1''',
                (ident, ident, ident)
            ).fetchone()
            if row:
                if not row.get('is_active', 1):
                    return None
                if check_password_hash(row['password_hash'], pwd):
                    out = dict(row)
                    if not (out.get('email') or '').strip() and out.get('employee_id'):
                        erow = db.execute('SELECT email FROM employees WHERE id=?', (out['employee_id'],)).fetchone()
                        if erow and erow.get('email'):
                            out['email'] = erow['email']
                    return out
                return None
            db_empty = (db.execute('SELECT COUNT(*) FROM users').fetchone()[0] == 0)
    except Exception as e:
        logger.warning(f"DB user authentication error (env fallback blocked): {e}")
        return None

    if db_empty and verify_admin_login(ident, pwd):
        admin_user, _ = get_admin_credentials()
        return {
            'id': None,
            'username': admin_user,
            'full_name': 'Super Admin',
            'email': '',
            'role': 'super_admin',
            'employee_id': None,
            'is_active': 1,
        }
    return None

def get_current_user_context():
    """Returns active authenticated user context (from session, API key, or scoped enrollment token), or None."""
    if hasattr(g, '_current_user_ctx'):
        return g._current_user_ctx

    ctx = None
    if session.get('authenticated') is True:
        # Enforce idle session expiration
        now_ts = int(time.time())
        last_active = session.get('last_active')
        if last_active and SESSION_IDLE_SECONDS > 0 and (now_ts - int(last_active)) > SESSION_IDLE_SECONDS:
            session.clear()
            g._current_user_ctx = None
            return None

        uid = session.get('user_id')
        uname = session.get('user') or ''
        sess_ver = int(session.get('session_version') or 1)
        try:
            with connect() as db:
                row = None
                if uid:
                    row = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()
                elif uname:
                    row = db.execute('SELECT * FROM users WHERE LOWER(username)=LOWER(?) LIMIT 1', (uname,)).fetchone()
                if row:
                    db_ver = int(row.get('session_version') or 1)
                    if not row.get('is_active', 1) or db_ver != sess_ver:
                        session.clear()
                        g._current_user_ctx = None
                        return None
                    ctx = {
                        'id': row['id'],
                        'username': row['username'],
                        'full_name': row['full_name'] or row['username'],
                        'email': row.get('email') or '',
                        'role': row['role'] if row['role'] in VALID_ROLES else 'user',
                        'employee_id': row.get('employee_id'),
                        'mfa_enabled': bool(row.get('mfa_enabled', 0)),
                        'session_version': db_ver,
                        'is_api_key': False,
                    }
                elif uid is not None:
                    # User ID no longer exists in DB -> invalidate session immediately
                    session.clear()
                    g._current_user_ctx = None
                    return None
        except Exception:
            pass

        if ctx is None and session.get('authenticated') is True and uid is None and uname:
            ctx = {
                'id': None,
                'username': uname,
                'full_name': session.get('full_name') or uname,
                'email': session.get('email') or '',
                'role': session.get('role') if session.get('role') in VALID_ROLES else 'user',
                'employee_id': session.get('employee_id'),
                'mfa_enabled': False,
                'session_version': 1,
                'is_api_key': False,
            }
        if ctx is not None:
            session['last_active'] = now_ts
    else:
        token = _extract_api_token()
        if token and verify_token(token):
            ctx = {
                'id': None,
                'username': 'Remote Agent',
                'full_name': 'Remote Agent',
                'email': '',
                'role': 'admin',
                'employee_id': None,
                'mfa_enabled': False,
                'session_version': 1,
                'is_api_key': True,
            }
        elif token and verify_enrollment_token(token) and request.path == '/api/autodiscover' and request.method == 'POST':
            ctx = {
                'id': None,
                'username': 'Enrollment Agent',
                'full_name': 'Enrollment Agent',
                'email': '',
                'role': 'admin',
                'employee_id': None,
                'mfa_enabled': False,
                'session_version': 1,
                'is_api_key': True,
                'is_enrollment_token': True,
            }

    g._current_user_ctx = ctx
    return ctx

def is_admin_authenticated() -> bool:
    return session.get('authenticated') is True and get_current_user_context() is not None

def is_local_ip(ip_str: str) -> bool:
    """Checks whether an IP or hostname belongs to local, private, or loopback networks."""
    if not ip_str:
        return False
    host_only = ip_str.split(':')[0].strip().strip('[]').lower()
    if host_only in ('localhost', '127.0.0.1', '::1', '0.0.0.0', 'testserver'):
        return True
    try:
        ip = ipaddress.ip_address(host_only)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        # Check for standard local domain suffixes
        if host_only.endswith(('.local', '.lan', '.internal', '.home', '.corp')):
            return True
        return False

def is_public_ip(ip_str: str) -> bool:
    """Checks whether a string is a publicly routable or external IP address."""
    if not ip_str:
        return False
    host_only = ip_str.split(':')[0].strip().strip('[]')
    try:
        ip = ipaddress.ip_address(host_only)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local)
    except ValueError:
        return False

def _is_trusted_proxy(remote_addr: str) -> bool:
    if not remote_addr:
        return False
    try:
        ip_obj = ipaddress.ip_address(remote_addr.split('%')[0])
    except ValueError:
        return False

    # Loopback proxies are safe defaults; other proxy addresses/networks must be
    # explicitly configured so arbitrary LAN clients cannot spoof forwarding headers.
    if ip_obj.is_loopback:
        return True
    for entry in (x.strip() for x in os.getenv('TRUSTED_PROXIES', '').split(',')):
        if not entry:
            continue
        try:
            if '/' in entry:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return True
            elif ip_obj == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False

def is_secure_connection() -> bool:
    """Detects if request is served over HTTPS directly or behind a trusted reverse proxy."""
    if request.is_secure or request.scheme == 'https':
        return True
    if _is_trusted_proxy(request.remote_addr or ''):
        if request.headers.get('X-Forwarded-Proto', '').lower() == 'https':
            return True
        if request.headers.get('X-Forwarded-Ssl', '').lower() == 'on':
            return True
        if request.headers.get('Front-End-Https', '').lower() == 'on':
            return True
    return False

def get_client_ip() -> str:
    """Extracts client IP, trusting forwarding headers only from trusted reverse proxies."""
    remote = request.remote_addr or '127.0.0.1'
    if _is_trusted_proxy(remote):
        for header in ('CF-Connecting-IP', 'X-Real-IP'):
            val = request.headers.get(header)
            if val:
                return val.split(',')[0].strip()
        xff = request.headers.get('X-Forwarded-For')
        if xff:
            return xff.split(',')[0].strip()
    return remote

_SAFE_HOST_RE = re.compile(r'^(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]{1,253})(?::\d{1,5})?$')
_SAFE_URL_TOKEN_RE = re.compile(r'^[A-Za-z0-9._-]{0,200}$')

def _get_validated_host() -> str:
    """Returns sanitized forwarded/request Host header or falls back cleanly to local IP:port (blocks Host header injection)."""
    if _is_trusted_proxy(request.remote_addr or ''):
        xfh = (request.headers.get('X-Forwarded-Host') or '').split(',')[0].strip()
        if xfh and _SAFE_HOST_RE.match(xfh) and '..' not in xfh:
            return xfh
    raw_host = (request.host or '').strip()
    if raw_host and _SAFE_HOST_RE.match(raw_host) and '..' not in raw_host:
        return raw_host
    port = os.environ.get('PORT', '5000').strip()
    if not port.isdigit():
        port = '5000'
    primary_ip = hd.get_primary_ip()
    if is_local_ip(primary_ip):
        return f"{primary_ip}:{port}"
    return f"127.0.0.1:{port}"

def enforce_https_or_local_ip():
    """
    Enforces network access security:
    - Direct access via public IP and port over HTTP is strictly FORBIDDEN (403).
    - Access is only permitted via HTTPS URL or from private Local Network IPs.
    - Public domain requests over plain HTTP are automatically upgraded/redirected to HTTPS (301).
    - Configured via RESTRICT_PUBLIC_HTTP and ALLOW_LOCAL_IP in Dockerfile / environment.
    """
    restrict_public = os.getenv('RESTRICT_PUBLIC_HTTP', 'true').lower() in ('true', '1', 'yes')
    if not restrict_public:
        return None

    # Exclude internal Docker/k8s healthchecks from blocking
    if request.path == '/api/health':
        return None

    # 1. Allow if request is already encrypted over HTTPS
    if is_secure_connection():
        return None

    # 2. Allow if request host is a local/private IP (127.0.0.1, 192.168.x.x, 10.x.x.x, localhost)
    safe_host = _get_validated_host()
    req_host = safe_host.split(':')[0] if safe_host else ''
    client_ip = get_client_ip()

    allow_local = os.getenv('ALLOW_LOCAL_IP', 'true').lower() in ('true', '1', 'yes')
    if allow_local and is_local_ip(req_host):
        return None

    # 3. If accessed directly via public IP and port without HTTPS -> Block immediately with 403
    if is_public_ip(req_host):
        logger.warning(f"Blocked unauthorized direct public IP HTTP access from {client_ip} to host {request.host}")
        if request.path.startswith('/api/'):
            return jsonify(
                error="Access Restricted: Direct HTTP access via public IP and port is not permitted. Please access via a secure HTTPS URL or connect from the local network.",
                ok=False
            ), 403
        return render_template_string(
            """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403 Forbidden — Access Restricted</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0F172A; color: #F8FAFC; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; padding: 20px; box-sizing: border-box; }
    .card { background: #1E293B; border: 1px solid #334155; border-radius: 14px; padding: 36px; max-width: 500px; text-align: center; box-shadow: 0 20px 40px rgba(0,0,0,0.5); }
    .icon { font-size: 40px; margin-bottom: 16px; }
    h1 { color: #F43F5E; font-size: 22px; margin: 0 0 12px 0; font-weight: 600; }
    p { color: #94A3B8; font-size: 14px; line-height: 1.6; margin: 0 0 12px 0; }
    .allowed-box { background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.25); border-radius: 8px; padding: 12px; margin-top: 18px; text-align: left; font-size: 13px; color: #E2E8F0; }
    .allowed-box ul { margin: 6px 0 0 0; padding-left: 20px; }
    .badge { display: inline-block; background: #334155; color: #94A3B8; padding: 4px 10px; border-radius: 6px; font-family: monospace; font-size: 11px; margin-top: 16px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">🔒</div>
    <h1>Direct IP &amp; Port Access Restricted</h1>
    <p>Opening this application directly via public IP and port over unencrypted HTTP is not permitted for security reasons.</p>
    <div class="allowed-box">
      <strong>Authorized Access Methods:</strong>
      <ul>
        <li>Secure <strong>HTTPS URL</strong> (e.g. <code>https://assets.yourcompany.com</code>)</li>
        <li>Authorized <strong>Local Network IP</strong> (e.g. <code>192.168.x.x</code> or <code>10.x.x.x</code>)</li>
      </ul>
    </div>
    <div class="badge">HTTP 403 &bull; SSL/TLS or Local IP Required</div>
  </div>
</body>
</html>"""
        ), 403

    # 4. If accessed via a public domain name over HTTP -> Automatically redirect to HTTPS
    safe_path = '/' + (request.full_path or '/').lstrip('/')
    if '\\' in safe_path or '\r' in safe_path or '\n' in safe_path:
        safe_path = '/'
    secure_url = f"https://{safe_host}{safe_path}"
    return redirect(secure_url, code=301)

def _is_allowed_cors_origin(origin: str) -> bool:
    if not origin:
        return False
    try:
        o = urllib.parse.urlparse(origin)
        if o.netloc and o.netloc.lower() == _get_validated_host().lower():
            return True
    except Exception:
        pass
    extra = os.getenv('ALLOWED_ORIGINS', '')
    allowed = {x.strip().rstrip('/').lower() for x in extra.split(',') if x.strip()}
    return origin.rstrip('/').lower() in allowed

@app.before_request
def enforce_security_and_auth():
    # 1. Enforce HTTPS or Local IP network restriction first
    resp = enforce_https_or_local_ip()
    if resp is not None:
        return resp

    # 2. Strict CORS origin handling for /api/* (never wildcard '*')
    origin = request.headers.get('Origin', '').strip()
    if request.method == 'OPTIONS' and request.path.startswith('/api/'):
        if origin and _is_allowed_cors_origin(origin):
            pre = app.make_response(('', 204))
            pre.headers['Access-Control-Allow-Origin'] = origin
            pre.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, DELETE, OPTIONS'
            pre.headers['Access-Control-Allow-Headers'] = 'Content-Type, X-CSRF-Token, X-Asset-Key, Authorization, X-Web-UI'
            pre.headers['Access-Control-Allow-Credentials'] = 'true'
            pre.headers['Vary'] = 'Origin'
            return pre
        return jsonify(error='CORS preflight rejected', ok=False), 403

    if origin and request.path.startswith('/api/') and not _is_allowed_cors_origin(origin):
        security_logger.warning(f"Blocked cross-origin API request from Origin '{origin}' to {request.path} from {get_client_ip()}")
        return jsonify(error='Cross-origin request blocked by CORS policy', ok=False), 403

    # 3. API rate limiting (skip healthcheck; give lightweight live camera frame polling higher burst cap)
    if request.path.startswith('/api/') and request.path != '/api/health':
        client_ip = get_client_ip()
        if request.path == '/api/scan/frame':
            limit = int(os.getenv('FRAME_SCAN_RATE_LIMIT', '600'))
            bucket = f"frame:{client_ip}"
        else:
            is_exp = any(request.path.startswith(p) for p in _EXPENSIVE_RATE_PATHS)
            limit = int(os.getenv('EXPENSIVE_API_RATE_LIMIT', '30')) if is_exp else int(os.getenv('API_RATE_LIMIT', '240'))
            bucket = f"{'exp' if is_exp else 'api'}:{client_ip}"
        allowed, remaining, retry_after = _check_rate_limit(bucket, limit=limit, window_sec=60)
        g._rate_limit_remaining = remaining
        g._rate_limit_limit = limit
        if not allowed:
            security_logger.warning(f"API rate limit exceeded on {request.path} from {client_ip}")
            res = jsonify(error='Too many requests. Please slow down and try again shortly.', ok=False, retry_after=retry_after)
            res.status_code = 429
            res.headers['Retry-After'] = str(retry_after)
            return res

    # 4. Whitelisted endpoints that never require login:
    whitelist_exact = (
        '/api/health',
        '/login',
        '/forgot-password',
        '/logout',
        '/agent.sh',
        '/agent.py',
        '/agent.ps1',
        '/brand/logo',
        '/favicon.ico',
    )
    if (
        request.path in whitelist_exact
        or request.path.startswith(('/static/', '/e/', '/sh/', '/ps/', '/set-password/'))
    ):
        if origin and not _is_allowed_cors_origin(origin):
            security_logger.warning(f"Blocked cross-origin request on {request.path} from Origin '{origin}' ({get_client_ip()})")
            return jsonify(error='Cross-origin request blocked by CORS policy', ok=False), 403
        # Enforce CSRF token on HTML login form submissions
        if request.path == '/login' and request.method == 'POST' and not request.is_json:
            if not _verify_csrf_token(request.form.get('_csrf_token', '')):
                security_logger.warning(f"CSRF check failed on HTML /login POST from {get_client_ip()}")
                return render_template('login.html', error='Session expired or invalid security token. Please try again.', username=request.form.get('username', ''), csrf_token=get_csrf_token(), mfa_required=False, next_url=_safe_next_url(request.form.get('next', '/'))), 403
        if request.path == '/logout':
            if request.method == 'POST':
                csrf_hdr = request.headers.get('X-CSRF-Token', '') or request.form.get('_csrf_token', '')
                if not _verify_csrf_token(csrf_hdr):
                    security_logger.warning(f"CSRF check failed on /logout POST from {get_client_ip()}")
                    return jsonify(error='CSRF validation failed', ok=False), 403
            elif request.method == 'GET':
                fetch_site = (request.headers.get('Sec-Fetch-Site') or '').strip().lower()
                if fetch_site == 'cross-site':
                    security_logger.warning(f"Blocked cross-site GET /logout CSRF attempt from {get_client_ip()}")
                    return jsonify(error='Cross-site logout blocked', ok=False), 403
        return None

    # 5. If accessing API endpoints (/api/*):
    if request.path.startswith('/api/'):
        ctx = get_current_user_context()
        if ctx is None:
            return jsonify(error='Unauthorized: Login or valid ASSET_API_KEY required', ok=False), 401
        # Enforce CSRF token on cookie-authenticated browser mutations
        if not ctx.get('is_api_key') and request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            csrf_hdr = request.headers.get('X-CSRF-Token', '') or request.form.get('_csrf_token', '')
            if not _verify_csrf_token(csrf_hdr):
                security_logger.warning(f"CSRF validation failed for user '{ctx.get('username')}' on {request.method} {request.path} from {get_client_ip()}")
                return jsonify(error='CSRF validation failed. Please refresh the page and try again.', ok=False), 403
        return None

    # 6. For HTML pages (/ and any other UI route):
    if not is_admin_authenticated():
        if request.method == 'GET' and request.path.startswith('/asset/'):
            safe_next = _safe_next_url(request.full_path.rstrip('?'))
            if safe_next != '/':
                return redirect(f"/login?{urllib.parse.urlencode({'next': safe_next})}")
        return redirect('/login')

    return None

@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '0'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'camera=(self), microphone=(), geolocation=(), payment=(), usb=()'
    response.headers['Cross-Origin-Opener-Policy'] = 'same-origin'
    response.headers['Cross-Origin-Resource-Policy'] = 'same-origin'
    if 'Content-Security-Policy' not in response.headers:
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'self'; "
            "form-action 'self';"
        )
    if request.path.startswith('/api/') or request.path in ('/', '/login', '/forgot-password', '/portal') or request.path.startswith(('/asset/', '/set-password/')):
        response.headers.setdefault('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        response.headers.setdefault('Pragma', 'no-cache')
    elif request.path.startswith('/static/'):
        if request.args.get('v'):
            response.headers['Cache-Control'] = 'public, max-age=86400'
        else:
            response.headers.setdefault('Cache-Control', 'public, max-age=3600')
    origin = request.headers.get('Origin', '').strip()
    if origin and _is_allowed_cors_origin(origin):
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Access-Control-Allow-Credentials'] = 'true'
        response.headers['Vary'] = 'Origin'
    if hasattr(g, '_rate_limit_limit'):
        response.headers['X-RateLimit-Limit'] = str(g._rate_limit_limit)
        response.headers['X-RateLimit-Remaining'] = str(g._rate_limit_remaining)
    if is_secure_connection():
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains; preload'

    # Lightweight response compression for JSON, HTML, JS, CSS, and SVG payloads
    try:
        mt = (response.mimetype or '').lower()
        compressible = (
            mt.startswith('text/')
            or mt in ('application/json', 'application/javascript', 'text/javascript', 'image/svg+xml')
        )
        if (
            compressible
            and 200 <= response.status_code < 300
            and 'Content-Encoding' not in response.headers
            and 'gzip' in (request.headers.get('Accept-Encoding') or '').lower()
        ):
            if response.direct_passthrough and request.path.startswith('/static/'):
                response.direct_passthrough = False
            if not response.direct_passthrough:
                raw_body = response.get_data()
                if len(raw_body) >= 1024:
                    gz_body = gzip.compress(raw_body, compresslevel=5)
                    if len(gz_body) < len(raw_body):
                        response.set_data(gz_body)
                        response.headers['Content-Encoding'] = 'gzip'
                        response.headers['Content-Length'] = str(len(gz_body))
                        vary_hdr = response.headers.get('Vary', '')
                        if 'Accept-Encoding' not in vary_hdr:
                            response.headers['Vary'] = f"{vary_hdr}, Accept-Encoding".lstrip(', ')
    except Exception:
        pass
    return response

@app.errorhandler(400)
def handle_bad_request(e):
    if request.path.startswith('/api/'):
        msg = getattr(e, 'description', 'Bad Request')
        return jsonify(error=str(msg), ok=False), 400
    return e

@app.errorhandler(404)
def handle_not_found(e):
    if request.path.startswith('/api/'):
        return jsonify(error='Resource not found', ok=False), 404
    return e

@app.errorhandler(405)
def handle_method_not_allowed(e):
    if request.path.startswith('/api/'):
        return jsonify(error='Method not allowed', ok=False), 405
    return e

@app.errorhandler(413)
def handle_payload_too_large(e):
    return jsonify(error='Request payload exceeds maximum allowed size (16MB)', ok=False), 413

@app.errorhandler(500)
def handle_internal_error(e):
    logger.error(f"Internal server error: {e}", exc_info=True)
    if request.path.startswith('/api/'):
        return jsonify(error='Internal server error', ok=False), 500
    return "An internal server error occurred.", 500

FIELDS = [
    'barcode', 'barcode_format', 'asset_type', 'manufacturer', 'model',
    'serial_number', 'product_code', 'cpu', 'cpu_model', 'ram', 'storage',
    'os_name', 'ip_address', 'mac_address', 'motherboard', 'device_name', 'hostname',
    'ram_vendor', 'ram_size', 'ram_serial',
    'storage_vendor', 'storage_model', 'storage_serial', 'storage_size',
    'motherboard_mfg', 'motherboard_product', 'motherboard_serial',
    'assigned_to', 'assigned_employee_id', 'assigned_date',
    'department', 'location', 'status', 'notes',
    'deprecated_at', 'deprecation_reason',
    'invoice_number', 'purchase_date', 'vendor_name', 'vendor_details',
    'purchase_price', 'currency', 'warranty_months', 'warranty_expiry',
    'useful_life_years', 'salvage_value', 'depreciation_method', 'depreciated_value',
    'bill_filename', 'bill_original_name', 'bill_mime_type', 'bill_details_json'
]

DECIMAL_FIELDS = {'purchase_price', 'useful_life_years', 'salvage_value', 'depreciated_value'}
INT_FIELDS = {'warranty_months', 'assigned_employee_id'}
FINANCIAL_BILL_FIELDS = (
    'invoice_number', 'purchase_date', 'vendor_name', 'vendor_details',
    'purchase_price', 'currency', 'warranty_months', 'warranty_expiry',
    'useful_life_years', 'salvage_value', 'depreciation_method', 'depreciated_value',
    'bill_filename', 'bill_original_name', 'bill_mime_type',
    'assigned_employee_id', 'assigned_date'
)

VALID_STATUSES = ['Available', 'Assigned', 'In Repair', 'Retired', 'Deprecated']

FIELD_LABELS = {
    'cpu': 'Processor (CPU)',
    'cpu_model': 'CPU Model',
    'ram': 'RAM Capacity',
    'ram_size': 'RAM Size',
    'ram_vendor': 'RAM Manufacturer',
    'ram_serial': 'RAM Serial No.',
    'storage': 'Storage Capacity',
    'storage_size': 'Disk Size',
    'storage_vendor': 'Storage Manufacturer',
    'storage_model': 'Storage Model',
    'storage_serial': 'Disk Serial No.',
    'motherboard': 'Motherboard',
    'motherboard_mfg': 'Motherboard Mfg',
    'motherboard_product': 'Motherboard Product',
    'motherboard_serial': 'Motherboard Serial',
    'os_name': 'Operating System',
    'ip_address': 'IP Address',
    'mac_address': 'MAC Address',
    'device_name': 'Device Name',
    'hostname': 'Hostname',
    'assigned_to': 'Assigned Employee',
    'assigned_employee_id': 'Assigned Employee ID',
    'assigned_date': 'Assign Date',
    'department': 'Department',
    'location': 'Office Location',
    'status': 'Status',
    'notes': 'Remarks & Notes',
    'asset_type': 'Device Category',
    'manufacturer': 'Manufacturer',
    'model': 'Model',
    'product_code': 'Product Code / SKU',
    'deprecated_at': 'Deprecation Date',
    'deprecation_reason': 'Deprecation Reason',
    'invoice_number': 'Invoice / Bill No.',
    'purchase_date': 'Purchase Date',
    'vendor_name': 'Vendor Name',
    'vendor_details': 'Vendor Details',
    'purchase_price': 'Purchase Price',
    'currency': 'Currency',
    'warranty_months': 'Warranty (Months)',
    'warranty_expiry': 'Warranty Expiry',
    'useful_life_years': 'Useful Life (Years)',
    'salvage_value': 'Salvage Value',
    'depreciation_method': 'Depreciation Method',
    'depreciated_value': 'Depreciated Value',
    'bill_filename': 'Bill Attachment',
    'bill_original_name': 'Bill File Name',
    'bill_details_json': 'Scanned Bill Details',
}

def get_current_actor():
    ctx = get_current_user_context()
    if ctx:
        return ctx.get('username') or ctx.get('full_name') or 'Admin'
    return 'Admin'

def log_asset_event(db, asset_id, action_type, title, details=None, changed_by=None, asset_info=None):
    """
    Persistently logs all device lifecycle events:
    Modifications, Spec Changes, Employee Assignments, Status Changes, Deprecations, and Registrations.
    """
    now = datetime.now(UTC).isoformat()
    if changed_by is None:
        changed_by = get_current_actor()

    asset_barcode = ''
    asset_serial = ''
    device_name = ''
    if asset_info:
        asset_barcode = asset_info.get('barcode') or ''
        asset_serial = asset_info.get('serial_number') or ''
        device_name = asset_info.get('device_name') or asset_info.get('hostname') or f"{asset_info.get('manufacturer', '')} {asset_info.get('model', '')}".strip()
    elif asset_id:
        try:
            row = db.execute('SELECT barcode, serial_number, device_name, hostname, manufacturer, model FROM assets WHERE id=?', (asset_id,)).fetchone()
            if row:
                asset_barcode = row['barcode'] or ''
                asset_serial = row['serial_number'] or ''
                device_name = row['device_name'] or row['hostname'] or f"{row['manufacturer'] or ''} {row['model'] or ''}".strip()
        except Exception:
            pass

    details_str = json.dumps(details) if isinstance(details, (dict, list)) else (str(details) if details else '')
    try:
        db.execute(
            '''INSERT INTO asset_logs (asset_id, asset_barcode, asset_serial, device_name, action_type, title, details, changed_by, timestamp)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (asset_id, asset_barcode, asset_serial, device_name, action_type, title, details_str, changed_by, now)
        )
    except Exception as e:
        logger.error(f"Failed to record asset audit log: {e}")

def _norm_diff_value(field, val):
    if val is None or val == '':
        return ''
    if field in DECIMAL_FIELDS:
        num = ai.to_float(val, None)
        return f"{num:.2f}" if num is not None else ''
    if field in INT_FIELDS:
        num = ai.to_int(val, None)
        return str(num) if num is not None else ''
    return str(val).strip()

def compute_asset_diff(old, new):
    """Computes field-by-field differences between old and new asset states."""
    diffs = []
    skip_fields = {
        'barcode', 'barcode_format', 'depreciated_value', 'bill_mime_type',
        'bill_filename', 'assigned_employee_id', 'assigned_date'
    }
    for f in FIELDS:
        if f in skip_fields:
            continue
        old_val = _norm_diff_value(f, old.get(f))
        new_val = _norm_diff_value(f, new.get(f))
        if old_val != new_val:
            diffs.append({
                'field': f,
                'label': FIELD_LABELS.get(f, f.replace('_', ' ').title()),
                'old': old_val,
                'new': new_val
            })
    return diffs

class RowWrapper(dict):
    """Provides compatibility with dict-based and index-based column access."""
    def __init__(self, d):
        super().__init__(d)
        self._values = list(d.values())

    def __getitem__(self, item):
        if isinstance(item, int):
            return self._values[item]
        return super().__getitem__(item)

    def keys(self):
        return super().keys()

class CursorWrapper:
    def __init__(self, cursor):
        self.cursor = cursor
        self.rowcount = cursor.rowcount
        self.lastrowid = getattr(cursor, 'lastrowid', None)

    def fetchone(self):
        row = self.cursor.fetchone()
        if row is None:
            return None
        return RowWrapper(row)

    def fetchall(self):
        rows = self.cursor.fetchall()
        return [RowWrapper(r) for r in rows]

class DBWrapper:
    def __init__(self, conn=None, pool=None):
        self.conn = conn
        self._pool = pool

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        conn_ok = True
        if exc_type is None:
            try:
                self.commit()
            except Exception:
                conn_ok = False
        else:
            try:
                self.rollback()
            except Exception:
                conn_ok = False
        if self._pool is not None and conn_ok and getattr(self.conn, 'open', False):
            try:
                self._pool.put_nowait(self.conn)
                return
            except queue.Full:
                pass
        try:
            self.close()
        except Exception:
            pass

    def execute(self, sql, params=None):
        sql_mysql = sql.replace('?', '%s')
        cur = self.conn.cursor()
        cur.execute(sql_mysql, tuple(params) if params is not None else ())
        return CursorWrapper(cur)

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def close(self):
        self.conn.close()

_DB_POOL = queue.LifoQueue(maxsize=24)
_WORKING_MYSQL_HOST = None


def _open_mysql_connection():
    """Creates a fresh MySQL connection, trying the last-known working host first."""
    global _WORKING_MYSQL_HOST
    hosts_to_try = [
        _WORKING_MYSQL_HOST,
        os.environ.get('MYSQL_HOST', '127.0.0.1'),
        'mysql',
        '127.0.0.1',
        'host.docker.internal'
    ]
    seen = set()
    hosts = [h for h in hosts_to_try if h and not (h in seen or seen.add(h))]
    last_err = None
    for h in hosts:
        try:
            conn = pymysql.connect(
                host=h,
                port=int(os.environ.get('MYSQL_PORT', 3306)),
                user=os.environ.get('MYSQL_USER', 'asset_user'),
                password=os.environ.get('MYSQL_PASSWORD', ''),
                database=os.environ.get('MYSQL_DATABASE', 'it_asset_manager'),
                charset='utf8mb4',
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=False,
                connect_timeout=5,
                read_timeout=15,
                write_timeout=15
            )
            _WORKING_MYSQL_HOST = h
            return conn
        except Exception as e:
            last_err = e
    logger.error(f"Failed to connect to MySQL across hosts {hosts}: {last_err}")
    raise RuntimeError("Database connection error")


def connect():
    """Checks out a pooled MySQL connection (reconnecting transparently if stale)."""
    while True:
        try:
            conn = _DB_POOL.get_nowait()
        except queue.Empty:
            conn = None
        if conn is None:
            break
        try:
            if getattr(conn, 'open', False):
                conn.ping(reconnect=True)
                return DBWrapper(conn=conn, pool=_DB_POOL)
            conn.close()
        except Exception:
            try:
                conn.close()
            except Exception:
                pass
    return DBWrapper(conn=_open_mysql_connection(), pool=_DB_POOL)

APP_VOLUME_SCHEMA_VERSION = 26


def _ensure_table_columns(db, table_name: str, column_specs: tuple) -> int:
    """Idempotently adds missing columns on an existing MySQL table (safe for old Docker volumes)."""
    added = 0
    try:
        existing_info = {r['Field']: r for r in db.execute(f'SHOW COLUMNS FROM `{table_name}`').fetchall()}
        for col_name, col_def in column_specs:
            if col_name not in existing_info:
                db.execute(f'ALTER TABLE `{table_name}` ADD COLUMN `{col_name}` {col_def}')
                added += 1
        return added, existing_info
    except Exception as col_err:
        logger.warning(f"Column verification skipped on '{table_name}': {col_err}")
        return added, {}


def init_db():
    with connect() as db:
        db.execute('''CREATE TABLE IF NOT EXISTS assets (
          id INT AUTO_INCREMENT PRIMARY KEY,
          barcode VARCHAR(255) NOT NULL UNIQUE,
          barcode_format VARCHAR(100),
          asset_type VARCHAR(100),
          manufacturer VARCHAR(255),
          model VARCHAR(255),
          serial_number VARCHAR(255),
          product_code VARCHAR(255),
          cpu TEXT,
          cpu_model TEXT,
          ram VARCHAR(255),
          storage TEXT,
          os_name VARCHAR(255),
          ip_address VARCHAR(100),
          mac_address VARCHAR(100),
          motherboard TEXT,
          device_name VARCHAR(255),
          hostname VARCHAR(255),
          ram_vendor VARCHAR(255),
          ram_size VARCHAR(100),
          ram_serial VARCHAR(255),
          storage_vendor VARCHAR(255),
          storage_model VARCHAR(255),
          storage_serial VARCHAR(255),
          storage_size VARCHAR(100),
          motherboard_mfg VARCHAR(255),
          motherboard_product VARCHAR(255),
          motherboard_serial VARCHAR(255),
          assigned_to VARCHAR(255),
          assigned_employee_id INT NULL,
          assigned_date VARCHAR(50) NULL,
          department VARCHAR(255),
          location VARCHAR(255),
          status VARCHAR(50),
          notes TEXT,
          deprecated_at VARCHAR(100) NULL,
          deprecation_reason TEXT NULL,
          invoice_number VARCHAR(100) NULL,
          purchase_date VARCHAR(50) NULL,
          vendor_name VARCHAR(255) NULL,
          vendor_details TEXT NULL,
          purchase_price DECIMAL(12, 2) NULL,
          currency VARCHAR(16) NULL,
          warranty_months INT NULL,
          warranty_expiry VARCHAR(50) NULL,
          useful_life_years DECIMAL(5, 2) NULL,
          salvage_value DECIMAL(12, 2) NULL,
          depreciation_method VARCHAR(32) NULL,
          depreciated_value DECIMAL(12, 2) NULL,
          bill_filename VARCHAR(255) NULL,
          bill_original_name VARCHAR(255) NULL,
          bill_mime_type VARCHAR(100) NULL,
          bill_details_json LONGTEXT NULL,
          last_seen_at VARCHAR(100) NULL,
          handover_accepted_at VARCHAR(100) NULL,
          handover_accepted_by VARCHAR(255) NULL,
          handover_notes TEXT NULL,
          installed_software LONGTEXT NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_serial (serial_number),
          INDEX idx_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Full column verification so any previous-version MySQL volume upgrades cleanly
        assets_mig_cols = (
            ('barcode_format', 'VARCHAR(100) NULL'),
            ('asset_type', 'VARCHAR(100) NULL'),
            ('manufacturer', 'VARCHAR(255) NULL'),
            ('model', 'VARCHAR(255) NULL'),
            ('serial_number', 'VARCHAR(255) NULL'),
            ('product_code', 'VARCHAR(255) NULL'),
            ('cpu', 'TEXT NULL'),
            ('cpu_model', 'TEXT NULL'),
            ('ram', 'VARCHAR(255) NULL'),
            ('storage', 'TEXT NULL'),
            ('os_name', 'VARCHAR(255) NULL'),
            ('ip_address', 'VARCHAR(100) NULL'),
            ('mac_address', 'VARCHAR(100) NULL'),
            ('motherboard', 'TEXT NULL'),
            ('device_name', 'VARCHAR(255) NULL'),
            ('hostname', 'VARCHAR(255) NULL'),
            ('ram_vendor', 'VARCHAR(255) NULL'),
            ('ram_size', 'VARCHAR(100) NULL'),
            ('ram_serial', 'VARCHAR(255) NULL'),
            ('storage_vendor', 'VARCHAR(255) NULL'),
            ('storage_model', 'VARCHAR(255) NULL'),
            ('storage_serial', 'VARCHAR(255) NULL'),
            ('storage_size', 'VARCHAR(100) NULL'),
            ('motherboard_mfg', 'VARCHAR(255) NULL'),
            ('motherboard_product', 'VARCHAR(255) NULL'),
            ('motherboard_serial', 'VARCHAR(255) NULL'),
            ('assigned_to', 'VARCHAR(255) NULL'),
            ('assigned_employee_id', 'INT NULL'),
            ('assigned_date', 'VARCHAR(50) NULL'),
            ('department', 'VARCHAR(255) NULL'),
            ('location', 'VARCHAR(255) NULL'),
            ('status', 'VARCHAR(50) NULL'),
            ('notes', 'TEXT NULL'),
            ('deprecated_at', 'VARCHAR(100) NULL'),
            ('deprecation_reason', 'TEXT NULL'),
            ('invoice_number', 'VARCHAR(100) NULL'),
            ('purchase_date', 'VARCHAR(50) NULL'),
            ('vendor_name', 'VARCHAR(255) NULL'),
            ('vendor_details', 'TEXT NULL'),
            ('purchase_price', 'DECIMAL(12, 2) NULL'),
            ('currency', 'VARCHAR(16) NULL'),
            ('warranty_months', 'INT NULL'),
            ('warranty_expiry', 'VARCHAR(50) NULL'),
            ('useful_life_years', 'DECIMAL(5, 2) NULL'),
            ('salvage_value', 'DECIMAL(12, 2) NULL'),
            ('depreciation_method', 'VARCHAR(32) NULL'),
            ('depreciated_value', 'DECIMAL(12, 2) NULL'),
            ('bill_filename', 'VARCHAR(255) NULL'),
            ('bill_original_name', 'VARCHAR(255) NULL'),
            ('bill_mime_type', 'VARCHAR(100) NULL'),
            ('bill_details_json', 'LONGTEXT NULL'),
            ('last_seen_at', 'VARCHAR(100) NULL'),
            ('handover_accepted_at', 'VARCHAR(100) NULL'),
            ('handover_accepted_by', 'VARCHAR(255) NULL'),
            ('handover_notes', 'TEXT NULL'),
            ('installed_software', 'LONGTEXT NULL'),
            ('created_at', "VARCHAR(100) NOT NULL DEFAULT ''"),
            ('updated_at', "VARCHAR(100) NOT NULL DEFAULT ''"),
        )
        _ensure_table_columns(db, 'assets', assets_mig_cols)

        # Ensure critical legacy column types are wide enough & indexes exist
        try:
            col_info = {r['Field']: r for r in db.execute('SHOW COLUMNS FROM `assets`').fetchall()}
            for txt_col in ('cpu', 'cpu_model', 'storage', 'motherboard', 'notes', 'vendor_details', 'deprecation_reason'):
                ctype = str((col_info.get(txt_col) or {}).get('Type', '')).lower()
                if ctype.startswith('varchar('):
                    db.execute(f'ALTER TABLE `assets` MODIFY COLUMN `{txt_col}` TEXT NULL')
            sw_type = str((col_info.get('installed_software') or {}).get('Type', '')).lower()
            if sw_type and sw_type != 'longtext':
                db.execute('ALTER TABLE `assets` MODIFY COLUMN `installed_software` LONGTEXT NULL')

            idx_names = {r['Key_name'] for r in db.execute('SHOW INDEX FROM `assets`').fetchall()}
            if 'idx_serial' not in idx_names:
                db.execute('CREATE INDEX `idx_serial` ON `assets` (`serial_number`)')
            if 'idx_status' not in idx_names:
                db.execute('CREATE INDEX `idx_status` ON `assets` (`status`)')
            if 'idx_assigned_emp' not in idx_names:
                db.execute('CREATE INDEX `idx_assigned_emp` ON `assets` (`assigned_employee_id`)')
        except Exception as widen_err:
            logger.warning(f"Asset column/index upgrade check: {widen_err}")

        # Employee Directory Table
        db.execute('''CREATE TABLE IF NOT EXISTS employees (
          id INT AUTO_INCREMENT PRIMARY KEY,
          employee_code VARCHAR(100) NULL,
          name VARCHAR(255) NOT NULL,
          email VARCHAR(255) NULL,
          phone VARCHAR(100) NULL,
          designation VARCHAR(255) NULL,
          department VARCHAR(255) NULL,
          location VARCHAR(255) NULL,
          joining_date VARCHAR(50) NULL,
          status VARCHAR(50) DEFAULT 'Active',
          notes TEXT NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_emp_name (name),
          INDEX idx_emp_email (email),
          INDEX idx_emp_dept (department)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Multi-User Accounts & RBAC Table
        db.execute('''CREATE TABLE IF NOT EXISTS users (
          id INT AUTO_INCREMENT PRIMARY KEY,
          username VARCHAR(100) NOT NULL UNIQUE,
          full_name VARCHAR(255) NOT NULL,
          email VARCHAR(255) NULL,
          password_hash VARCHAR(255) NOT NULL,
          role VARCHAR(32) NOT NULL DEFAULT 'user',
          employee_id INT NULL,
          is_active TINYINT(1) NOT NULL DEFAULT 1,
          mfa_secret VARCHAR(255) NULL,
          mfa_enabled TINYINT(1) NOT NULL DEFAULT 0,
          last_totp_step INT NULL,
          session_version INT NOT NULL DEFAULT 1,
          last_login_at VARCHAR(100) NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_user_role (role),
          INDEX idx_user_email (email)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        user_mig_cols = (
            ('email', 'VARCHAR(255) NULL'),
            ('employee_id', 'INT NULL'),
            ('is_active', 'TINYINT(1) NOT NULL DEFAULT 1'),
            ('mfa_secret', 'VARCHAR(255) NULL'),
            ('mfa_enabled', 'TINYINT(1) NOT NULL DEFAULT 0'),
            ('last_totp_step', 'INT NULL'),
            ('session_version', 'INT NOT NULL DEFAULT 1'),
            ('last_login_at', 'VARCHAR(100) NULL'),
            ('created_at', "VARCHAR(100) NOT NULL DEFAULT ''"),
            ('updated_at', "VARCHAR(100) NOT NULL DEFAULT ''"),
        )
        try:
            ucols_info = {r['Field']: r for r in db.execute('SHOW COLUMNS FROM users').fetchall()}
            for uc, udef in user_mig_cols:
                if uc not in ucols_info:
                    db.execute(f'ALTER TABLE users ADD COLUMN {uc} {udef}')
            if 'mfa_secret' in ucols_info and '64' in str(ucols_info['mfa_secret'].get('Type', '')):
                db.execute('ALTER TABLE users MODIFY COLUMN mfa_secret VARCHAR(255) NULL')
        except Exception as ucol_err:
            logger.warning(f"Could not verify users columns: {ucol_err}")

        # Shared brute-force & login rate limiting table (consistent across workers)
        db.execute('''CREATE TABLE IF NOT EXISTS login_rate_limits (
          limit_key VARCHAR(190) PRIMARY KEY,
          attempts INT NOT NULL DEFAULT 0,
          window_start INT NOT NULL,
          locked_until INT NOT NULL DEFAULT 0,
          updated_at VARCHAR(100) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Ensure at least one Super Admin account exists (seeded from env credentials or secure random secret)
        try:
            sa_count = db.execute("SELECT COUNT(*) FROM users WHERE role='super_admin'").fetchone()[0]
            if sa_count == 0:
                admin_user, admin_pass = get_admin_credentials()
                if not admin_pass:
                    admin_pass = secrets.token_urlsafe(16)
                    security_logger.warning(
                        "ADMIN_PASSWORD not set in environment; generated one-time bootstrap Super Admin credentials "
                        f"for user '{admin_user}'. Set ADMIN_PASSWORD in .env or reset password via CLI."
                    )
                now_seed = datetime.now(UTC).isoformat()
                existing_u = db.execute('SELECT id FROM users WHERE LOWER(username)=LOWER(?)', (admin_user,)).fetchone()
                if existing_u:
                    db.execute("UPDATE users SET role='super_admin', is_active=1 WHERE id=?", (existing_u['id'],))
                else:
                    db.execute(
                        '''INSERT INTO users (username, full_name, email, password_hash, role, employee_id, is_active, session_version, created_at, updated_at)
                           VALUES (?, ?, ?, ?, 'super_admin', NULL, 1, 1, ?, ?)''',
                        (admin_user, 'Super Admin', '', generate_password_hash(admin_pass), now_seed, now_seed)
                    )
        except Exception as seed_err:
            logger.warning(f"Super Admin seeding check: {seed_err}")

        # Permanent Audit & Activity Log Table
        db.execute('''CREATE TABLE IF NOT EXISTS asset_logs (
          id INT AUTO_INCREMENT PRIMARY KEY,
          asset_id INT NULL,
          asset_barcode VARCHAR(255) NULL,
          asset_serial VARCHAR(255) NULL,
          device_name VARCHAR(255) NULL,
          action_type VARCHAR(50) NOT NULL,
          title VARCHAR(255) NOT NULL,
          details TEXT NULL,
          changed_by VARCHAR(100) NULL,
          timestamp VARCHAR(100) NOT NULL,
          INDEX idx_log_asset_id (asset_id),
          INDEX idx_log_action (action_type),
          INDEX idx_log_time (timestamp)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Configuration Change Alerts Table (triggered on re-enrollment config drift)
        db.execute('''CREATE TABLE IF NOT EXISTS config_alerts (
          id INT AUTO_INCREMENT PRIMARY KEY,
          asset_id INT NOT NULL,
          asset_barcode VARCHAR(255) NULL,
          asset_serial VARCHAR(255) NULL,
          device_name VARCHAR(255) NULL,
          alert_type VARCHAR(50) NOT NULL DEFAULT 'CONFIG_CHANGED',
          title VARCHAR(255) NOT NULL,
          changes_json TEXT NULL,
          source VARCHAR(100) NOT NULL DEFAULT 'Remote Agent',
          is_dismissed TINYINT(1) NOT NULL DEFAULT 0,
          dismissed_by VARCHAR(100) NULL,
          dismissed_at VARCHAR(100) NULL,
          created_at VARCHAR(100) NOT NULL,
          INDEX idx_cfg_alert_dismissed (is_dismissed),
          INDEX idx_cfg_alert_asset (asset_id),
          INDEX idx_cfg_alert_created (created_at)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Maintenance & Repair Tickets Table
        db.execute('''CREATE TABLE IF NOT EXISTS asset_repairs (
          id INT AUTO_INCREMENT PRIMARY KEY,
          asset_id INT NOT NULL,
          issue_title VARCHAR(255) NOT NULL,
          issue_details TEXT NULL,
          vendor_name VARCHAR(255) NULL,
          ticket_ref VARCHAR(120) NULL,
          status VARCHAR(32) NOT NULL DEFAULT 'Open',
          cost DECIMAL(12, 2) NOT NULL DEFAULT 0.00,
          currency VARCHAR(16) NOT NULL DEFAULT 'INR',
          is_warranty_claim TINYINT(1) NOT NULL DEFAULT 0,
          sent_date VARCHAR(50) NULL,
          expected_return_date VARCHAR(50) NULL,
          resolved_at VARCHAR(100) NULL,
          created_by VARCHAR(100) NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_repair_asset (asset_id),
          INDEX idx_repair_status (status)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Software Licenses & Subscriptions Table
        db.execute('''CREATE TABLE IF NOT EXISTS software_licenses (
          id INT AUTO_INCREMENT PRIMARY KEY,
          software_name VARCHAR(255) NOT NULL,
          vendor VARCHAR(255) NULL,
          license_key VARCHAR(255) NULL,
          license_type VARCHAR(64) NOT NULL DEFAULT 'Subscription',
          seats_total INT NOT NULL DEFAULT 1,
          renewal_date VARCHAR(50) NULL,
          cost DECIMAL(12, 2) NULL,
          currency VARCHAR(16) NOT NULL DEFAULT 'INR',
          notes TEXT NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_lic_name (software_name)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Software License Seat Assignments
        db.execute('''CREATE TABLE IF NOT EXISTS license_assignments (
          id INT AUTO_INCREMENT PRIMARY KEY,
          license_id INT NOT NULL,
          employee_id INT NULL,
          assigned_to VARCHAR(255) NULL,
          asset_id INT NULL,
          assigned_date VARCHAR(50) NULL,
          notes TEXT NULL,
          created_at VARCHAR(100) NOT NULL,
          INDEX idx_lic_assign_lic (license_id),
          INDEX idx_lic_assign_emp (employee_id),
          INDEX idx_lic_assign_asset (asset_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Employee Handover Requests -> Super Admin Approval Queue
        db.execute('''CREATE TABLE IF NOT EXISTS handover_requests (
          id INT AUTO_INCREMENT PRIMARY KEY,
          asset_id INT NOT NULL,
          employee_id INT NULL,
          requested_by_user_id INT NULL,
          requested_by_username VARCHAR(120) NOT NULL,
          requested_by_name VARCHAR(255) NOT NULL,
          requested_status VARCHAR(50) NOT NULL DEFAULT 'Available',
          reason TEXT NULL,
          status VARCHAR(32) NOT NULL DEFAULT 'Pending',
          approved_status VARCHAR(50) NULL,
          reviewed_by_user_id INT NULL,
          reviewed_by VARCHAR(120) NULL,
          review_notes TEXT NULL,
          reviewed_at VARCHAR(100) NULL,
          created_at VARCHAR(100) NOT NULL,
          updated_at VARCHAR(100) NOT NULL,
          INDEX idx_hr_asset (asset_id),
          INDEX idx_hr_status (status),
          INDEX idx_hr_emp (employee_id)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        # Shared Persistent System Settings (Notifications, Backup Schedule)
        db.execute('''CREATE TABLE IF NOT EXISTS system_settings (
          setting_key VARCHAR(120) PRIMARY KEY,
          setting_value LONGTEXT NULL,
          updated_at VARCHAR(100) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;''')

        _ensure_table_columns(db, 'system_settings', (
            ('setting_value', 'LONGTEXT NULL'),
            ('updated_at', "VARCHAR(100) NOT NULL DEFAULT ''"),
        ))
        _ensure_table_columns(db, 'employees', (
            ('employee_code', 'VARCHAR(100) NULL'),
            ('email', 'VARCHAR(255) NULL'),
            ('phone', 'VARCHAR(100) NULL'),
            ('designation', 'VARCHAR(255) NULL'),
            ('department', 'VARCHAR(255) NULL'),
            ('location', 'VARCHAR(255) NULL'),
            ('joining_date', 'VARCHAR(50) NULL'),
            ('status', "VARCHAR(50) DEFAULT 'Active'"),
            ('notes', 'TEXT NULL'),
        ))
        _ensure_table_columns(db, 'asset_logs', (
            ('asset_barcode', 'VARCHAR(255) NULL'),
            ('asset_serial', 'VARCHAR(255) NULL'),
            ('device_name', 'VARCHAR(255) NULL'),
            ('details', 'TEXT NULL'),
            ('changed_by', 'VARCHAR(100) NULL'),
        ))
        _ensure_table_columns(db, 'config_alerts', (
            ('asset_barcode', 'VARCHAR(255) NULL'),
            ('asset_serial', 'VARCHAR(255) NULL'),
            ('device_name', 'VARCHAR(255) NULL'),
            ('alert_type', "VARCHAR(50) NOT NULL DEFAULT 'CONFIG_CHANGED'"),
            ('changes_json', 'TEXT NULL'),
            ('source', "VARCHAR(100) NOT NULL DEFAULT 'Remote Agent'"),
            ('is_dismissed', 'TINYINT(1) NOT NULL DEFAULT 0'),
            ('dismissed_by', 'VARCHAR(100) NULL'),
            ('dismissed_at', 'VARCHAR(100) NULL'),
        ))
        _ensure_table_columns(db, 'asset_repairs', (
            ('issue_details', 'TEXT NULL'),
            ('vendor_name', 'VARCHAR(255) NULL'),
            ('ticket_ref', 'VARCHAR(120) NULL'),
            ('status', "VARCHAR(32) NOT NULL DEFAULT 'Open'"),
            ('cost', 'DECIMAL(12, 2) NOT NULL DEFAULT 0.00'),
            ('currency', "VARCHAR(16) NOT NULL DEFAULT 'INR'"),
            ('is_warranty_claim', 'TINYINT(1) NOT NULL DEFAULT 0'),
            ('sent_date', 'VARCHAR(50) NULL'),
            ('expected_return_date', 'VARCHAR(50) NULL'),
            ('resolved_at', 'VARCHAR(100) NULL'),
            ('created_by', 'VARCHAR(100) NULL'),
        ))
        _ensure_table_columns(db, 'software_licenses', (
            ('vendor', 'VARCHAR(255) NULL'),
            ('license_key', 'VARCHAR(255) NULL'),
            ('license_type', "VARCHAR(64) NOT NULL DEFAULT 'Subscription'"),
            ('seats_total', 'INT NOT NULL DEFAULT 1'),
            ('renewal_date', 'VARCHAR(50) NULL'),
            ('cost', 'DECIMAL(12, 2) NULL'),
            ('currency', "VARCHAR(16) NOT NULL DEFAULT 'INR'"),
            ('notes', 'TEXT NULL'),
        ))
        _ensure_table_columns(db, 'license_assignments', (
            ('employee_id', 'INT NULL'),
            ('assigned_to', 'VARCHAR(255) NULL'),
            ('asset_id', 'INT NULL'),
            ('assigned_date', 'VARCHAR(50) NULL'),
            ('notes', 'TEXT NULL'),
        ))
        _ensure_table_columns(db, 'handover_requests', (
            ('employee_id', 'INT NULL'),
            ('requested_by_user_id', 'INT NULL'),
            ('requested_by_username', "VARCHAR(120) NOT NULL DEFAULT ''"),
            ('requested_by_name', "VARCHAR(255) NOT NULL DEFAULT ''"),
            ('requested_status', "VARCHAR(50) NOT NULL DEFAULT 'Available'"),
            ('reason', 'TEXT NULL'),
            ('status', "VARCHAR(32) NOT NULL DEFAULT 'Pending'"),
            ('approved_status', 'VARCHAR(50) NULL'),
            ('reviewed_by_user_id', 'INT NULL'),
            ('reviewed_by', 'VARCHAR(120) NULL'),
            ('review_notes', 'TEXT NULL'),
            ('reviewed_at', 'VARCHAR(100) NULL'),
        ))

        resequence_asset_ids(db)


def resequence_asset_ids(db):
    """
    Compacts assets.id sequentially (1..N in ascending order) and keeps
    asset_logs / config_alerts references and AUTO_INCREMENT synchronized.
    Uses a MySQL advisory lock for concurrency safety across workers.
    """
    locked = False
    try:
        lock_row = db.execute("SELECT GET_LOCK('it_asset_id_reseq', 5)").fetchone()
        locked = bool(lock_row and list(lock_row.values())[0] == 1)
    except Exception:
        pass

    try:
        stats = db.execute('SELECT COUNT(*) AS cnt, COALESCE(MAX(id), 0) AS max_id FROM assets').fetchone()
        cnt = int(stats['cnt'] or 0)
        max_id = int(stats['max_id'] or 0)

        # Keep historical audit snapshots for deleted assets intact via serial/barcode without binding to newly compacted IDs
        db.execute('UPDATE asset_logs SET asset_id=NULL WHERE asset_id IS NOT NULL AND asset_id NOT IN (SELECT id FROM assets)')
        db.execute('DELETE FROM config_alerts WHERE asset_id NOT IN (SELECT id FROM assets)')
        db.execute('DELETE FROM asset_repairs WHERE asset_id NOT IN (SELECT id FROM assets)')
        db.execute('DELETE FROM handover_requests WHERE asset_id NOT IN (SELECT id FROM assets)')
        db.execute('UPDATE license_assignments SET asset_id=NULL WHERE asset_id IS NOT NULL AND asset_id NOT IN (SELECT id FROM assets)')

        if max_id != cnt:
            rows = db.execute('SELECT id FROM assets ORDER BY id ASC').fetchall()
            for new_id, r in enumerate(rows, start=1):
                old_id = int(r['id'])
                if old_id != new_id:
                    db.execute('UPDATE assets SET id=? WHERE id=?', (new_id, old_id))
                    db.execute('UPDATE asset_logs SET asset_id=? WHERE asset_id=?', (new_id, old_id))
                    db.execute('UPDATE config_alerts SET asset_id=? WHERE asset_id=?', (new_id, old_id))
                    db.execute('UPDATE asset_repairs SET asset_id=? WHERE asset_id=?', (new_id, old_id))
                    db.execute('UPDATE handover_requests SET asset_id=? WHERE asset_id=?', (new_id, old_id))
                    db.execute('UPDATE license_assignments SET asset_id=? WHERE asset_id=?', (new_id, old_id))

        next_ai = cnt + 1
        try:
            db.execute(f'ALTER TABLE assets AUTO_INCREMENT = {int(next_ai)}')
        except Exception as ai_err:
            logger.warning(f"Could not update assets AUTO_INCREMENT: {ai_err}")
    finally:
        if locked:
            try:
                db.execute("SELECT RELEASE_LOCK('it_asset_id_reseq')")
            except Exception:
                pass

def upgrade_volume_and_db(max_wait_sec: int = 25) -> dict:
    """
    Runs automatically on container rebuild/startup to upgrade persistent Docker volumes:
    - Ensures /app/data subdirs (bills, backups, branding) exist
    - Waits cleanly for MySQL and runs idempotent schema/column migrations across all tables
    - Backfills missing feature settings (branding, backup_schedule, notifications) & legacy rows
    """
    _ensure_dir_safe(BILLS_DIR)
    _ensure_dir_safe(BACKUPS_DIR, mode=0o700)
    _ensure_dir_safe(BRANDING_DIR)

    deadline = time.monotonic() + max(1, int(max_wait_sec))
    last_err = None
    while time.monotonic() < deadline:
        try:
            with connect() as test_db:
                test_db.execute('SELECT 1')
            last_err = None
            break
        except Exception as err:
            last_err = err
            time.sleep(1.0)
    if last_err is not None:
        raise last_err

    now = datetime.now(UTC).isoformat()
    with connect() as lock_db:
        locked = False
        try:
            lr = lock_db.execute("SELECT GET_LOCK('itam_volume_upgrade', 15)").fetchone()
            locked = bool(lr and list(lr.values())[0] == 1)
        except Exception:
            pass
        try:
            # 1. Inspect current state on a short-lived connection and close it before running backup/DDL
            needs_pre_backup = False
            prev_ver = 0
            try:
                with connect() as chk_db:
                    existing_tbls = {list(r.values())[0] for r in chk_db.execute('SHOW TABLES').fetchall()}
                    if 'system_settings' in existing_tbls:
                        vrow = chk_db.execute("SELECT setting_value FROM system_settings WHERE setting_key='volume_schema_version'").fetchone()
                        if vrow and vrow.get('setting_value'):
                            prev_ver = int((json.loads(vrow['setting_value']) or {}).get('schema_version') or 0)
                    if 'assets' in existing_tbls and prev_ver < APP_VOLUME_SCHEMA_VERSION:
                        acnt_row = chk_db.execute('SELECT COUNT(*) AS cnt FROM assets').fetchone()
                        needs_pre_backup = bool(acnt_row and int(acnt_row.get('cnt') or 0) > 0)
            except Exception as chk_err:
                logger.warning(f"Pre-upgrade schema check warning: {chk_err}")

            # 2. Take an automatic safety snapshot before upgrading an existing populated database
            bkp_dir, _, _ = _get_backups_dir()
            if needs_pre_backup and _is_dir_writable(bkp_dir):
                try:
                    pre_bkp = create_system_backup(
                        reason=f'auto_pre_upgrade_v{prev_ver}_to_v{APP_VOLUME_SCHEMA_VERSION}',
                        keep_last=14,
                    )
                    logger.info(
                        f"Pre-upgrade safety backup created: {pre_bkp.get('filename')} "
                        f"(schema v{prev_ver} -> v{APP_VOLUME_SCHEMA_VERSION})"
                    )
                except Exception as bkp_err:
                    logger.warning(f"Pre-upgrade safety backup skipped: {bkp_err}")

            # 3. Run schema creation, column/index migrations, and ID compaction on its own connection
            init_db()

            # 4. Backfill settings and legacy rows on a clean post-DDL connection
            with connect() as mig_db:
                defaults_map = {
                    'branding': {
                        'app_name': 'IT Asset Manager',
                        'app_subtitle': 'Enterprise v2.2',
                        'logo_filename': '',
                        'logo_mime': '',
                        'updated_at': '',
                    },
                    'backup_schedule': {
                        'enabled': True,
                        'keep_last': 14,
                        'last_run_date': '',
                    },
                    'notifications': {
                        'warranty_lead_days': 30,
                        'stale_agent_days': 30,
                        'daily_digest_enabled': False,
                        'webhook_url': '',
                        'smtp_host': '',
                        'smtp_port': 587,
                        'smtp_username': '',
                        'smtp_password': '',
                        'smtp_use_tls': True,
                        'smtp_from': '',
                        'smtp_to': '',
                    },
                }
                for skey, sdefaults in defaults_map.items():
                    row = mig_db.execute('SELECT setting_value FROM system_settings WHERE setting_key=?', (skey,)).fetchone()
                    if not row:
                        mig_db.execute(
                            'INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)',
                            (skey, json.dumps(sdefaults), now)
                        )
                    else:
                        try:
                            cur_val = json.loads(row.get('setting_value') or '{}') or {}
                        except Exception:
                            cur_val = {}
                        merged = {**sdefaults, **cur_val}
                        if merged != cur_val:
                            mig_db.execute(
                                'UPDATE system_settings SET setting_value=?, updated_at=? WHERE setting_key=?',
                                (json.dumps(merged), now, skey)
                            )

                # Backfill legacy assets from older versions (null status, unlinked employee IDs, missing serial/barcode sync)
                mig_db.execute("UPDATE assets SET status='Available' WHERE status IS NULL OR TRIM(status)=''")
                mig_db.execute("UPDATE assets SET serial_number=barcode WHERE (serial_number IS NULL OR TRIM(serial_number)='') AND barcode IS NOT NULL AND TRIM(barcode)!=''")
                mig_db.execute("UPDATE assets SET created_at=? WHERE created_at IS NULL OR TRIM(created_at)=''", (now,))
                mig_db.execute("UPDATE assets SET updated_at=? WHERE updated_at IS NULL OR TRIM(updated_at)=''", (now,))

                emp_rows = mig_db.execute('SELECT id, name, email, employee_code FROM employees').fetchall()
                if emp_rows:
                    by_key = {}
                    for er in emp_rows:
                        for key_val in (er.get('name'), er.get('email'), er.get('employee_code')):
                            if key_val and str(key_val).strip():
                                by_key[str(key_val).strip().lower()] = er['id']
                    unlinked = mig_db.execute("SELECT id, assigned_to FROM assets WHERE assigned_employee_id IS NULL AND assigned_to IS NOT NULL AND TRIM(assigned_to)!=''").fetchall()
                    for ar in unlinked:
                        eid = by_key.get(str(ar['assigned_to']).strip().lower())
                        if eid:
                            mig_db.execute('UPDATE assets SET assigned_employee_id=? WHERE id=?', (eid, ar['id']))

                # Sync linked user email addresses from authoritative employee directory records
                linked_users = mig_db.execute(
                    '''SELECT u.id AS uid, u.email AS u_email, e.email AS e_email
                       FROM users u JOIN employees e ON e.id = u.employee_id
                       WHERE e.email IS NOT NULL AND TRIM(e.email) != ''
                         AND LOWER(TRIM(COALESCE(u.email, ''))) != LOWER(TRIM(e.email))'''
                ).fetchall()
                for lu in linked_users:
                    clean_e = str(lu['e_email']).strip()
                    conflict = mig_db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (clean_e, lu['uid'])).fetchone()
                    if not conflict:
                        mig_db.execute('UPDATE users SET email=?, updated_at=? WHERE id=?', (clean_e, now, lu['uid']))

                ver_payload = json.dumps({'schema_version': APP_VOLUME_SCHEMA_VERSION, 'upgraded_at': now})
                has_ver = mig_db.execute("SELECT setting_key FROM system_settings WHERE setting_key='volume_schema_version'").fetchone()
                if has_ver:
                    mig_db.execute("UPDATE system_settings SET setting_value=?, updated_at=? WHERE setting_key='volume_schema_version'", (ver_payload, now))
                else:
                    mig_db.execute("INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES ('volume_schema_version', ?, ?)", (ver_payload, now))
        finally:
            if locked:
                try:
                    lock_db.execute("SELECT RELEASE_LOCK('itam_volume_upgrade')")
                except Exception:
                    pass

    logger.info(f"Docker volume & MySQL schema auto-upgrade complete (schema v{APP_VOLUME_SCHEMA_VERSION})")
    return {'ok': True, 'schema_version': APP_VOLUME_SCHEMA_VERSION, 'upgraded_at': now}


if os.environ.get('ITAM_PREFLIGHT_DONE') != '1' and not os.environ.get('PYTEST_CURRENT_TEST'):
    try:
        init_db()
    except Exception as e:
        logger.warning(f"Initial MySQL table verification: {e}")

def _extract_api_token():
    # Accept API/enrollment keys strictly via HTTP headers (never URL query strings)
    token = request.headers.get('X-Asset-Key', '')
    if not token:
        auth_hdr = request.headers.get('Authorization', '')
        if auth_hdr.lower().startswith('bearer '):
            token = auth_hdr[7:].strip()
    return token.strip()

def get_configured_key():
    return os.environ.get('ASSET_API_KEY', '')

def verify_token(provided_key):
    server_token = get_configured_key()
    if not server_token or not provided_key:
        return False
    return hmac.compare_digest(provided_key.strip(), server_token.strip())

def protected(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        ctx = get_current_user_context()
        if ctx is not None:
            return fn(*args, **kwargs)
        return jsonify(error='Unauthorized: Login or valid ASSET_API_KEY required', ok=False), 401
    return wrapper

def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        ctx = get_current_user_context()
        if ctx is None:
            return jsonify(error='Unauthorized: Login required', ok=False), 401
        if ctx['role'] not in ('admin', 'super_admin'):
            return jsonify(error='Forbidden: Admin or Super Admin access required', ok=False), 403
        return fn(*args, **kwargs)
    return wrapper

def require_super_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        ctx = get_current_user_context()
        if ctx is None:
            return jsonify(error='Unauthorized: Login required', ok=False), 401
        if ctx['role'] != 'super_admin':
            return jsonify(error='Forbidden: Super Admin access required to delete records or manage users', ok=False), 403
        return fn(*args, **kwargs)
    return wrapper

def get_user_match_identifiers(db, ctx: dict):
    """Returns (emp_ids, lower_names) representing assets assigned to this user."""
    emp_ids = []
    names = []
    if not ctx:
        return emp_ids, names

    if ctx.get('employee_id'):
        emp_ids.append(int(ctx['employee_id']))
        row = db.execute('SELECT id, name FROM employees WHERE id=?', (ctx['employee_id'],)).fetchone()
        if row and row.get('name'):
            names.append(row['name'].strip().lower())

    if ctx.get('email'):
        rows = db.execute('SELECT id, name FROM employees WHERE LOWER(email)=LOWER(?)', (ctx['email'],)).fetchall()
        for r in rows:
            if r['id'] not in emp_ids:
                emp_ids.append(r['id'])
            if r.get('name'):
                names.append(r['name'].strip().lower())

    for cand in (ctx.get('full_name'), ctx.get('username')):
        if cand and cand.strip():
            names.append(cand.strip().lower())

    # Deduplicate preserving order
    seen_names = set()
    uniq_names = [n for n in names if not (n in seen_names or seen_names.add(n))]
    return emp_ids, uniq_names

def build_user_scope_sql(db, ctx: dict):
    """Returns (sql_clause, params) restricting asset queries to the current user's assigned assets."""
    if not ctx or ctx.get('role') in ('admin', 'super_admin'):
        return '', []
    emp_ids, names = get_user_match_identifiers(db, ctx)
    parts = []
    params = []
    if emp_ids:
        placeholders = ','.join(['?'] * len(emp_ids))
        parts.append(f'assigned_employee_id IN ({placeholders})')
        params.extend(emp_ids)
    if names:
        placeholders = ','.join(['?'] * len(names))
        parts.append(f'LOWER(TRIM(assigned_to)) IN ({placeholders})')
        params.extend(names)
    if not parts:
        return ' AND 1=0', []
    return f" AND ({' OR '.join(parts)})", params

def user_owns_asset(db, ctx: dict, asset_row: dict) -> bool:
    """Checks if a user can access a specific asset."""
    if not ctx:
        return False
    if ctx.get('role') in ('admin', 'super_admin'):
        return True
    if not asset_row:
        return False
    emp_ids, names = get_user_match_identifiers(db, ctx)
    if asset_row.get('assigned_employee_id') and int(asset_row['assigned_employee_id']) in emp_ids:
        return True
    assigned_name = (asset_row.get('assigned_to') or '').strip().lower()
    return bool(assigned_name and assigned_name in names)

def clean(value, limit=255):
    return str(value or '').strip()[:limit]

def sanitize_bill_filename(filename: str) -> str:
    """Validates a stored bill filename so it strictly resolves inside BILLS_DIR."""
    if not filename:
        return ''
    base = os.path.basename(str(filename).strip())
    if not re.fullmatch(r'[A-Za-z0-9_.-]{4,180}', base):
        return ''
    resolved = os.path.realpath(os.path.join(BILLS_DIR, base))
    bills_root = os.path.realpath(BILLS_DIR)
    if not resolved.startswith(bills_root + os.sep):
        return ''
    return base

def save_bill_bytes(raw_bytes: bytes, original_name: str = '', mime_type: str = ''):
    """Validates and persists uploaded bill bytes (image or PDF) into BILLS_DIR."""
    if not raw_bytes:
        raise ValueError('Empty bill file provided')

    orig_base = os.path.basename((original_name or 'bill').strip())[:200] or 'bill'
    ext = os.path.splitext(orig_base)[1].lower()
    if ext not in ALLOWED_BILL_EXTS:
        # Infer from mime_type or magic header
        if mime_type == 'application/pdf' or raw_bytes[:4] == b'%PDF':
            ext = '.pdf'
        elif mime_type == 'image/png' or raw_bytes[:8] == b'\x89PNG\r\n\x1a\n':
            ext = '.png'
        elif mime_type == 'image/webp' or (raw_bytes[:4] == b'RIFF' and raw_bytes[8:12] == b'WEBP'):
            ext = '.webp'
        elif mime_type in ('image/jpeg', 'image/jpg') or raw_bytes[:2] == b'\xff\xd8':
            ext = '.jpg'
        else:
            raise ValueError('Unsupported bill file type. Please upload JPG, PNG, WEBP, or PDF.')

    resolved_mime = mime_type or BILL_MIME_BY_EXT.get(ext, 'application/octet-stream')
    if ext == '.pdf':
        if raw_bytes[:4] != b'%PDF':
            raise ValueError('Invalid PDF bill file')
        resolved_mime = 'application/pdf'
    else:
        try:
            img = Image.open(io.BytesIO(raw_bytes))
            img.verify()
        except Exception as e:
            raise ValueError(f'Invalid image bill file: {e!s}')

    os.makedirs(BILLS_DIR, exist_ok=True)
    stored_name = f"bill_{uuid.uuid4().hex}{ext}"
    with open(os.path.join(BILLS_DIR, stored_name), 'wb') as out_f:
        out_f.write(raw_bytes)
    return stored_name, orig_base, resolved_mime

def remove_unreferenced_bill_file(db, bill_filename: str, exclude_asset_id=None):
    """Deletes a bill file from disk if no remaining asset references it."""
    safe_name = sanitize_bill_filename(bill_filename)
    if not safe_name:
        return
    try:
        if exclude_asset_id:
            cnt = db.execute(
                'SELECT COUNT(*) FROM assets WHERE bill_filename=? AND id!=?',
                (safe_name, exclude_asset_id)
            ).fetchone()[0]
        else:
            cnt = db.execute('SELECT COUNT(*) FROM assets WHERE bill_filename=?', (safe_name,)).fetchone()[0]
        if cnt == 0:
            path = os.path.join(BILLS_DIR, safe_name)
            if os.path.exists(path):
                os.remove(path)
    except Exception as e:
        logger.warning(f"Could not clean up bill file {safe_name}: {e}")

def clean_field_value(field: str, raw_val):
    if field in DECIMAL_FIELDS:
        val = ai.to_float(raw_val, None)
        if val is not None and val < 0:
            val = 0.0
        return round(val, 2) if val is not None else None
    if field in INT_FIELDS:
        val = ai.to_int(raw_val, None)
        if val is not None and val < 0:
            val = 0
        return val
    if field in ('notes', 'deprecation_reason', 'vendor_details'):
        return clean(raw_val, 2000)
    if field == 'bill_details_json':
        if raw_val is None or raw_val == '':
            return ''
        if isinstance(raw_val, dict):
            return json.dumps(raw_val)[:32000]
        raw_str = str(raw_val).strip()[:32000]
        try:
            parsed = json.loads(raw_str)
            return json.dumps(parsed)[:32000] if isinstance(parsed, dict) else ''
        except Exception:
            return ''
    if field == 'bill_filename':
        return sanitize_bill_filename(raw_val)
    return clean(raw_val, 255)

def enrich_financial_values(values: dict):
    """Normalizes purchase, warranty, and depreciation values on an asset dict before DB write."""
    p_date = ai.normalize_date_str(values.get('purchase_date'))
    w_months = ai.to_int(values.get('warranty_months'), None)
    w_expiry = ai.normalize_date_str(values.get('warranty_expiry'))
    w_info = ai.compute_warranty_info(p_date, w_months, w_expiry)

    values['purchase_date'] = w_info['purchase_date']
    values['warranty_months'] = w_info['warranty_months']
    values['warranty_expiry'] = w_info['warranty_expiry']

    price = ai.to_float(values.get('purchase_price'), None)
    values['purchase_price'] = round(price, 2) if price is not None else None

    if price is not None:
        values['currency'] = (values.get('currency') or 'INR').upper()[:16]
        asset_type = (values.get('asset_type') or 'Laptop').lower()
        default_life = ai.DEFAULT_USEFUL_LIFE_BY_TYPE.get(asset_type, 3.0)
        life = ai.to_float(values.get('useful_life_years'), None)
        values['useful_life_years'] = round(life if (life and life > 0) else default_life, 2)
        salvage = ai.to_float(values.get('salvage_value'), None)
        values['salvage_value'] = round(salvage if (salvage is not None and salvage >= 0) else 0.0, 2)
        method = values.get('depreciation_method') or 'Straight-Line'
        values['depreciation_method'] = method if method in ai.VALID_DEPRECIATION_METHODS else 'Straight-Line'
        dep = ai.calculate_depreciation(
            purchase_price=values['purchase_price'],
            purchase_date=values['purchase_date'],
            useful_life_years=values['useful_life_years'],
            salvage_value=values['salvage_value'],
            method=values['depreciation_method'],
        )
        values['depreciated_value'] = dep['depreciated_value']
    else:
        values['currency'] = (values.get('currency') or '').upper()[:16]
        values['depreciated_value'] = None
        if values.get('depreciation_method') and values['depreciation_method'] not in ai.VALID_DEPRECIATION_METHODS:
            values['depreciation_method'] = 'Straight-Line'

def prepare_asset_values(data: dict, default_status: str = 'Available') -> dict:
    """Normalizes incoming JSON asset payload into DB-ready field values."""
    values = {f: clean_field_value(f, data.get(f)) for f in FIELDS}

    if not values['serial_number'] and values['barcode']:
        values['serial_number'] = values['barcode']
    if not values['barcode'] and values['serial_number']:
        values['barcode'] = values['serial_number']

    if not values.get('hostname') and values.get('device_name'):
        values['hostname'] = values['device_name']
    if not values.get('device_name') and values.get('hostname'):
        values['device_name'] = values['hostname']
    if not values.get('cpu_model') and values.get('cpu'):
        values['cpu_model'] = values['cpu']
    if not values.get('cpu') and values.get('cpu_model'):
        values['cpu'] = values['cpu_model']

    raw_status = clean(data.get('status', ''))
    values['status'] = raw_status if raw_status in VALID_STATUSES else default_status
    if not values['asset_type']:
        values['asset_type'] = 'Laptop'

    if values.get('assigned_date'):
        values['assigned_date'] = ai.normalize_date_str(values['assigned_date']) or values['assigned_date']
    if not values.get('assigned_to') and not values.get('assigned_employee_id'):
        values['assigned_employee_id'] = None
        values['assigned_date'] = ''

    enrich_financial_values(values)
    return values

def _find_employee_row(db, emp_id=None, identifier=''):
    """Finds an employee by ID, name, email, or employee_code."""
    if emp_id:
        row = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if row:
            return row
    ident = (identifier or '').strip()
    if ident:
        return db.execute(
            '''SELECT * FROM employees
               WHERE LOWER(name)=LOWER(?)
                  OR (email != "" AND LOWER(email)=LOWER(?))
                  OR (employee_code != "" AND LOWER(employee_code)=LOWER(?))
               LIMIT 1''',
            (ident, ident, ident)
        ).fetchone()
    return None

def resolve_employee_link(db, values: dict):
    """Links assigned_employee_id <-> assigned_to and ensures assigned_date is set when assigned."""
    emp_id = values.get('assigned_employee_id')
    assigned_name = (values.get('assigned_to') or '').strip()
    emp = _find_employee_row(db, emp_id=emp_id, identifier=assigned_name)

    if emp:
        values['assigned_employee_id'] = emp['id']
        if not assigned_name:
            values['assigned_to'] = emp['name']
        if not values.get('department') and emp.get('department'):
            values['department'] = emp['department']
        if not values.get('location') and emp.get('location'):
            values['location'] = emp['location']
    else:
        values['assigned_employee_id'] = None

    if values.get('assigned_to'):
        if not values.get('assigned_date'):
            values['assigned_date'] = datetime.now(UTC).strftime('%Y-%m-%d')
    else:
        values['assigned_employee_id'] = None
        values['assigned_date'] = ''

def attach_employee_details(db, assets_list: list):
    """Attaches matching employee profile dict and scoped repair stats to serialized assets."""
    if not assets_list:
        return assets_list

    emp_ids = sorted({int(a['assigned_employee_id']) for a in assets_list if a.get('assigned_employee_id')})
    emp_names = sorted({str(a['assigned_to']).strip().lower() for a in assets_list if a.get('assigned_to') and not a.get('assigned_employee_id')})

    by_id = {}
    by_name = {}
    if emp_ids or emp_names:
        conds = []
        emp_params = []
        if emp_ids:
            conds.append(f"id IN ({','.join(['?'] * len(emp_ids))})")
            emp_params.extend(emp_ids)
        if emp_names:
            conds.append(f"LOWER(TRIM(name)) IN ({','.join(['?'] * len(emp_names))})")
            emp_params.extend(emp_names)
        emp_rows = db.execute(
            f"SELECT id, employee_code, name, email, phone, designation, department, location, joining_date, status FROM employees WHERE {' OR '.join(conds)}",
            emp_params
        ).fetchall()
        for r in emp_rows:
            ed = dict(r)
            by_id[ed['id']] = ed
            if ed.get('name'):
                by_name[ed['name'].strip().lower()] = ed

    asset_ids = sorted({int(a['id']) for a in assets_list if a.get('id')})
    rep_stats = {}
    if asset_ids:
        try:
            placeholders = ','.join(['?'] * len(asset_ids))
            rep_rows = db.execute(
                f'''SELECT asset_id, COUNT(*) AS total_repairs,
                           SUM(CASE WHEN status != 'Resolved' THEN 1 ELSE 0 END) AS open_repairs,
                           COALESCE(SUM(cost), 0) AS total_cost
                    FROM asset_repairs
                    WHERE asset_id IN ({placeholders})
                    GROUP BY asset_id''',
                asset_ids
            ).fetchall()
            for rr in rep_rows:
                rep_stats[int(rr['asset_id'])] = {
                    'repair_count': int(rr['total_repairs'] or 0),
                    'open_repair_count': int(rr['open_repairs'] or 0),
                    'total_repair_cost': float(rr['total_cost'] or 0),
                }
        except Exception:
            pass

    for a in assets_list:
        emp = None
        if a.get('assigned_employee_id') and a['assigned_employee_id'] in by_id:
            emp = by_id[a['assigned_employee_id']]
        elif a.get('assigned_to'):
            emp = by_name.get(str(a['assigned_to']).strip().lower())
        a['assigned_employee'] = emp
        rs = rep_stats.get(int(a.get('id') or 0), {'repair_count': 0, 'open_repair_count': 0, 'total_repair_cost': 0.0})
        a['repair_count'] = rs['repair_count']
        a['open_repair_count'] = rs['open_repair_count']
        a['total_repair_cost'] = rs['total_repair_cost']
    return assets_list

def serialize_asset(row) -> dict:
    """Converts a DB asset row to JSON-safe dict with live depreciation & warranty info."""
    if row is None:
        return None
    d = {}
    for k, v in dict(row).items():
        if isinstance(v, Decimal):
            d[k] = float(v)
        else:
            d[k] = v

    price = ai.to_float(d.get('purchase_price'), None)
    asset_type = (d.get('asset_type') or 'Laptop').lower()
    life = ai.to_float(d.get('useful_life_years'), None) or ai.DEFAULT_USEFUL_LIFE_BY_TYPE.get(asset_type, 3.0)
    salvage = ai.to_float(d.get('salvage_value'), 0.0) or 0.0
    method = d.get('depreciation_method') or 'Straight-Line'

    dep = ai.calculate_depreciation(
        purchase_price=price,
        purchase_date=d.get('purchase_date') or '',
        useful_life_years=life,
        salvage_value=salvage,
        method=method,
    )
    warranty = ai.compute_warranty_info(
        purchase_date=d.get('purchase_date') or '',
        warranty_months=d.get('warranty_months'),
        warranty_expiry=d.get('warranty_expiry') or '',
    )

    d['depreciation'] = dep
    d['depreciated_value'] = dep['depreciated_value']
    d['depreciated_amount'] = dep['depreciated_amount']
    d['depreciation_percent'] = dep['depreciation_percent']
    d['annual_depreciation'] = dep['annual_depreciation']
    d['warranty_expiry'] = warranty['warranty_expiry'] or d.get('warranty_expiry') or ''
    d['warranty_status'] = warranty['warranty_status']
    d['warranty_days_remaining'] = warranty['warranty_days_remaining']

    safe_bill = sanitize_bill_filename(d.get('bill_filename') or '')
    d['bill_filename'] = safe_bill
    d['has_bill'] = bool(safe_bill)
    d['bill_url'] = f"/api/assets/{d['id']}/bill" if (safe_bill and d.get('id')) else ''
    try:
        bd_raw = d.get('bill_details_json') or ''
        parsed_bd = json.loads(bd_raw) if isinstance(bd_raw, str) and bd_raw.strip() else (bd_raw if isinstance(bd_raw, dict) else None)
        d['bill_details'] = parsed_bd if isinstance(parsed_bd, dict) else None
    except Exception:
        d['bill_details'] = None
    try:
        sw_raw = d.get('installed_software') or '[]'
        d['installed_software_list'] = json.loads(sw_raw) if isinstance(sw_raw, str) else (sw_raw if isinstance(sw_raw, list) else [])
    except Exception:
        d['installed_software_list'] = []
    return d

LOGIN_MAX_ATTEMPTS = int(os.getenv('LOGIN_MAX_ATTEMPTS', '5'))
LOGIN_WINDOW_SECONDS = int(os.getenv('LOGIN_WINDOW_SECONDS', '900'))
LOGIN_LOCKOUT_SECONDS = int(os.getenv('LOGIN_LOCKOUT_SECONDS', '900'))

def _login_limit_keys(ip_addr: str, identifier: str):
    keys = [f"ip:{ip_addr}"]
    ident = (identifier or '').strip().lower()[:120]
    if ident:
        keys.append(f"acct:{ip_addr}:{ident}")
    return keys

def _check_login_lockout(ip_addr: str, identifier: str) -> int:
    """Returns remaining lockout seconds (>0) if locked out, else 0."""
    now_ts = int(time.time())
    keys = _login_limit_keys(ip_addr, identifier)
    try:
        with connect() as db:
            for k in keys:
                row = db.execute('SELECT locked_until FROM login_rate_limits WHERE limit_key=?', (k,)).fetchone()
                if row and int(row.get('locked_until') or 0) > now_ts:
                    return int(row['locked_until']) - now_ts
    except Exception:
        pass
    return 0

def _record_login_failure(ip_addr: str, identifier: str) -> int:
    """Increments failure counters and returns lockout seconds if threshold reached."""
    now_ts = int(time.time())
    now_iso = datetime.now(UTC).isoformat()
    max_lock = 0
    try:
        with connect() as db:
            for k in _login_limit_keys(ip_addr, identifier):
                limit_thresh = LOGIN_MAX_ATTEMPTS * 3 if k.startswith('ip:') else LOGIN_MAX_ATTEMPTS
                row = db.execute('SELECT attempts, window_start, locked_until FROM login_rate_limits WHERE limit_key=?', (k,)).fetchone()
                if row:
                    win_start = int(row.get('window_start') or 0)
                    attempts = int(row.get('attempts') or 0)
                    if (now_ts - win_start) > LOGIN_WINDOW_SECONDS:
                        win_start = now_ts
                        attempts = 1
                    else:
                        attempts += 1
                    locked_until = int(row.get('locked_until') or 0)
                    if attempts >= limit_thresh:
                        locked_until = now_ts + LOGIN_LOCKOUT_SECONDS
                        max_lock = max(max_lock, LOGIN_LOCKOUT_SECONDS)
                    db.execute(
                        'UPDATE login_rate_limits SET attempts=?, window_start=?, locked_until=?, updated_at=? WHERE limit_key=?',
                        (attempts, win_start, locked_until, now_iso, k)
                    )
                else:
                    db.execute(
                        'INSERT INTO login_rate_limits (limit_key, attempts, window_start, locked_until, updated_at) VALUES (?, 1, ?, 0, ?)',
                        (k, now_ts, now_iso)
                    )
    except Exception:
        pass
    return max_lock

def _clear_login_failures(ip_addr: str, identifier: str):
    try:
        with connect() as db:
            for k in _login_limit_keys(ip_addr, identifier):
                db.execute('DELETE FROM login_rate_limits WHERE limit_key=?', (k,))
    except Exception:
        pass

def _complete_login_session(user_rec: dict, client_ip: str):
    session.clear()
    session['user'] = user_rec['username']
    session['user_id'] = user_rec.get('id')
    session['role'] = user_rec.get('role') or 'user'
    session['full_name'] = user_rec.get('full_name') or user_rec['username']
    session['email'] = user_rec.get('email') or ''
    session['employee_id'] = user_rec.get('employee_id')
    session['session_version'] = int(user_rec.get('session_version') or 1)
    session['last_active'] = int(time.time())
    session['authenticated'] = True
    session.permanent = True
    get_csrf_token()
    if user_rec.get('id'):
        try:
            with connect() as db:
                db.execute('UPDATE users SET last_login_at=? WHERE id=?', (datetime.now(UTC).isoformat(), user_rec['id']))
        except Exception:
            pass
    security_logger.info(f"LOGIN_SUCCESS user='{user_rec['username']}' role='{session['role']}' ip='{client_ip}'")

def _safe_next_url(raw_next: str) -> str:
    cand = str(raw_next or '').strip()
    if not cand or cand.startswith('//') or '\\' in cand:
        return '/'
    parsed = urllib.parse.urlparse(cand)
    if parsed.scheme or parsed.netloc:
        return '/'
    if parsed.path in ('/', '/portal') or parsed.path.startswith('/asset/'):
        return cand
    return '/'

def _post_login_target(req_next: str, role: str) -> str:
    if (role or '').lower() == 'user':
        return '/portal'
    return req_next or '/'


@app.route('/login', methods=['GET', 'POST'])
def login():
    req_next = _safe_next_url(request.args.get('next') or request.form.get('next') or '/')
    if request.method in ('GET', 'HEAD'):
        if is_admin_authenticated():
            ctx_now = get_current_user_context()
            return redirect(_post_login_target(req_next, (ctx_now or {}).get('role', 'user')))
        mfa_exp = int(session.get('pending_mfa_exp') or 0)
        if session.get('pending_mfa_uid') and mfa_exp and int(time.time()) > mfa_exp:
            session.pop('pending_mfa_uid', None)
            session.pop('pending_mfa_user', None)
            session.pop('pending_mfa_exp', None)
        mfa_req = bool(session.get('pending_mfa_uid'))
        return render_template(
            'login.html',
            error=None,
            username=session.get('pending_mfa_user', ''),
            csrf_token=get_csrf_token(),
            mfa_required=mfa_req,
            next_url=req_next,
        )

    client_ip = get_client_ip()
    if request.is_json:
        data = request.get_json(silent=True) or {}
        username = str(data.get('username') or '').strip()
        password = str(data.get('password') or '')
        mfa_code = str(data.get('mfa_code') or '').strip()
        cancel_mfa = bool(data.get('cancel_mfa'))
        req_next = _safe_next_url(data.get('next') or req_next)
    else:
        username = str(request.form.get('username') or '').strip()
        password = str(request.form.get('password') or '')
        mfa_code = str(request.form.get('mfa_code') or '').strip()
        cancel_mfa = str(request.form.get('cancel_mfa') or '') == '1'

    if cancel_mfa:
        session.pop('pending_mfa_uid', None)
        session.pop('pending_mfa_user', None)
        session.pop('pending_mfa_exp', None)
        return render_template('login.html', error=None, username='', csrf_token=get_csrf_token(), mfa_required=False, next_url=req_next)

    # Check pending MFA step 2 if user already passed primary password check
    pending_uid = session.get('pending_mfa_uid')
    pending_exp = int(session.get('pending_mfa_exp') or 0)
    if pending_uid and not password and mfa_code:
        if pending_exp and int(time.time()) > pending_exp:
            session.pop('pending_mfa_uid', None)
            session.pop('pending_mfa_user', None)
            session.pop('pending_mfa_exp', None)
            msg = 'Two-factor verification session expired. Please sign in again.'
            return (jsonify(error=msg, ok=False), 401) if request.is_json else (render_template('login.html', error=msg, username='', csrf_token=get_csrf_token(), mfa_required=False, next_url=req_next), 401)
        pending_uname = session.get('pending_mfa_user', '')
        wait_sec = _check_login_lockout(client_ip, pending_uname)
        if wait_sec > 0:
            msg = f"Too many failed attempts. Account temporarily locked for {max(1, wait_sec // 60)} minute(s)."
            return (jsonify(error=msg, ok=False), 429) if request.is_json else (render_template('login.html', error=msg, username=pending_uname, csrf_token=get_csrf_token(), mfa_required=True, next_url=req_next), 429)
        with connect() as db:
            urow = db.execute('SELECT * FROM users WHERE id=? AND is_active=1', (pending_uid,)).fetchone()
            ok_totp, used_step = _verify_totp_with_replay_guard(
                (urow.get('mfa_secret') or '') if urow else '',
                mfa_code,
                last_used_step=(urow.get('last_totp_step') if urow else None),
            )
            if urow and ok_totp and used_step is not None:
                db.execute('UPDATE users SET last_totp_step=? WHERE id=?', (int(used_step), urow['id']))
        if urow and ok_totp:
            _clear_login_failures(client_ip, urow['username'])
            _complete_login_session(dict(urow), client_ip)
            target_url = _post_login_target(req_next, session['role'])
            return jsonify(ok=True, redirect=target_url, role=session['role']) if request.is_json else redirect(target_url)
        _record_login_failure(client_ip, pending_uname)
        security_logger.warning(f"MFA_FAILED user='{pending_uname}' ip='{client_ip}'")
        msg = 'Invalid or already-used 6-digit authenticator code'
        return (jsonify(error=msg, ok=False, mfa_required=True), 401) if request.is_json else (render_template('login.html', error=msg, username=pending_uname, csrf_token=get_csrf_token(), mfa_required=True, next_url=req_next), 401)

    wait_sec = _check_login_lockout(client_ip, username)
    if wait_sec > 0:
        security_logger.warning(f"LOGIN_LOCKOUT_BLOCKED user='{username}' ip='{client_ip}' remaining={wait_sec}s")
        msg = f"Too many failed login attempts. Try again in {max(1, (wait_sec + 59) // 60)} minute(s)."
        if request.is_json:
            res = jsonify(error=msg, ok=False, retry_after=wait_sec)
            res.status_code = 429
            res.headers['Retry-After'] = str(wait_sec)
            return res
        return render_template('login.html', error=msg, username=username, csrf_token=get_csrf_token(), mfa_required=False, next_url=req_next), 429

    user_rec = authenticate_user_credentials(username, password)
    if user_rec:
        if user_rec.get('mfa_enabled') and user_rec.get('mfa_secret'):
            if mfa_code:
                with connect() as db:
                    ok_totp, used_step = _verify_totp_with_replay_guard(
                        user_rec['mfa_secret'],
                        mfa_code,
                        last_used_step=user_rec.get('last_totp_step'),
                    )
                    if ok_totp and used_step is not None and user_rec.get('id'):
                        db.execute('UPDATE users SET last_totp_step=? WHERE id=?', (int(used_step), user_rec['id']))
                if ok_totp:
                    _clear_login_failures(client_ip, username)
                    _complete_login_session(user_rec, client_ip)
                    target_url = _post_login_target(req_next, session['role'])
                    return jsonify(ok=True, redirect=target_url, role=session['role']) if request.is_json else redirect(target_url)
                _record_login_failure(client_ip, username)
                security_logger.warning(f"MFA_FAILED user='{username}' ip='{client_ip}'")
                msg = 'Invalid or already-used 6-digit authenticator code'
                return (jsonify(error=msg, ok=False, mfa_required=True), 401) if request.is_json else (render_template('login.html', error=msg, username=username, csrf_token=get_csrf_token(), mfa_required=True, next_url=req_next), 401)
            session['pending_mfa_uid'] = user_rec['id']
            session['pending_mfa_user'] = user_rec['username']
            session['pending_mfa_exp'] = int(time.time()) + 300
            if request.is_json:
                return jsonify(ok=False, mfa_required=True, error='Enter 6-digit MFA code to complete sign in'), 401
            return render_template('login.html', error=None, username=user_rec['username'], csrf_token=get_csrf_token(), mfa_required=True, next_url=req_next)

        _clear_login_failures(client_ip, username)
        _complete_login_session(user_rec, client_ip)
        target_url = _post_login_target(req_next, session['role'])
        if request.is_json:
            return jsonify(ok=True, redirect=target_url, role=session['role'])
        return redirect(target_url)

    lock_s = _record_login_failure(client_ip, username)
    security_logger.warning(f"LOGIN_FAILED user='{username}' ip='{client_ip}' locked={lock_s > 0}")
    err_msg = 'Invalid username/email or password'
    if lock_s > 0:
        err_msg = f"Too many failed attempts. Account temporarily locked for {max(1, lock_s // 60)} minutes."
    status_code = 429 if lock_s > 0 else 401
    if request.is_json:
        return jsonify(error=err_msg, ok=False), status_code
    return render_template('login.html', error=err_msg, username=username, csrf_token=get_csrf_token(), mfa_required=False), status_code

@app.route('/logout', methods=['GET', 'POST'])
def logout():
    user = session.get('user', 'anonymous')
    session.clear()
    security_logger.info(f"LOGOUT user='{user}' ip='{get_client_ip()}'")
    return redirect('/login')

def serialize_user_context(ctx: dict) -> dict:
    role = (ctx or {}).get('role') or 'user'
    if role not in VALID_ROLES:
        role = 'user'
    return {
        'id': (ctx or {}).get('id'),
        'username': (ctx or {}).get('username') or '',
        'full_name': (ctx or {}).get('full_name') or (ctx or {}).get('username') or '',
        'email': (ctx or {}).get('email') or '',
        'role': role,
        'employee_id': (ctx or {}).get('employee_id'),
        'mfa_enabled': bool((ctx or {}).get('mfa_enabled', False)),
        'permissions': {
            'is_super_admin': role == 'super_admin',
            'is_admin': role in ('admin', 'super_admin'),
            'can_view_all_assets': role in ('admin', 'super_admin'),
            'can_modify_assets': role in ('admin', 'super_admin'),
            'can_assign_assets': role in ('admin', 'super_admin'),
            'can_manage_employees': role in ('admin', 'super_admin'),
            'can_view_system_logs': role in ('admin', 'super_admin'),
            'can_delete': role == 'super_admin',
            'can_manage_users': role == 'super_admin',
        }
    }

@app.get('/')
def index():
    if not is_admin_authenticated():
        return redirect('/login')
    ctx = get_current_user_context()
    if ctx and ctx.get('role') == 'user':
        return redirect('/portal')
    with connect() as db:
        lan_url = _resolve_app_base_url(db=db, require_trusted_for_unauth=False)
        _maybe_record_detected_domain(db, lan_url)
    parsed_url = urllib.parse.urlparse(lan_url) if lan_url else None
    lan_ip = (parsed_url.hostname if parsed_url and parsed_url.hostname else '') or hd.get_primary_ip()
    is_domain_host = bool(parsed_url and parsed_url.hostname and not _is_ip_literal(parsed_url.hostname) and parsed_url.hostname.lower() != 'localhost')
    current_user = serialize_user_context(ctx)
    return render_template(
        'index.html',
        lan_ip=lan_ip,
        lan_url=lan_url,
        is_domain_host=is_domain_host,
        admin_user=current_user['username'],
        current_user=current_user,
        csrf_token=get_csrf_token(),
    )

def _load_smtp_config(db) -> dict:
    """Loads SMTP settings from system_settings['notifications'] with environment variable fallbacks."""
    cfg = {**_default_notif_settings(), **(_get_system_setting(db, 'notifications', {}) or {})}
    if not (cfg.get('smtp_host') or '').strip():
        cfg['smtp_host'] = os.environ.get('SMTP_HOST', '').strip()
    if not cfg.get('smtp_port'):
        cfg['smtp_port'] = ai.to_int(os.environ.get('SMTP_PORT'), 587) or 587
    if not (cfg.get('smtp_username') or '').strip():
        cfg['smtp_username'] = (os.environ.get('SMTP_USERNAME') or os.environ.get('SMTP_USER') or '').strip()
    if not (cfg.get('smtp_password') or '').strip() and os.environ.get('SMTP_PASSWORD'):
        cfg['smtp_password'] = os.environ.get('SMTP_PASSWORD', '')
    if not (cfg.get('smtp_from') or '').strip():
        cfg['smtp_from'] = (os.environ.get('SMTP_FROM') or cfg.get('smtp_username') or '').strip()
    return cfg

def _send_smtp_email_sync(cfg: dict, to_email: str, subject: str, text_body: str, html_body: str = '') -> tuple:
    """Sends an email via configured SMTP server. Returns (ok: bool, err_msg: str)."""
    smtp_host = (cfg.get('smtp_host') or '').strip()
    to_addr = (to_email or '').strip()
    if not smtp_host or not to_addr:
        return False, 'smtp_not_configured'
    from_addr = (cfg.get('smtp_from') or cfg.get('smtp_username') or 'itam@localhost').strip()
    smtp_user = (cfg.get('smtp_username') or '').strip()
    if any(any(c in str(val or '') for c in ('\r', '\n', '\x00')) for val in (smtp_host, to_addr, from_addr, smtp_user, subject)):
        return False, 'invalid_header_characters'
    try:
        msg = EmailMessage()
        msg['Subject'] = subject
        msg['From'] = from_addr
        msg['To'] = to_addr
        msg.set_content(text_body)
        if html_body:
            msg.add_alternative(html_body, subtype='html')
        port = max(1, min(65535, int(cfg.get('smtp_port') or 587)))
        raw_pw = cfg.get('smtp_password') or ''
        smtp_pw = _decrypt_secret(raw_pw) if raw_pw.startswith('enc:') else raw_pw
        use_tls = bool(cfg.get('smtp_use_tls', True))
        if port == 465:
            with smtplib.SMTP_SSL(smtp_host, port, timeout=12, context=ssl.create_default_context()) as srv:
                if smtp_user and smtp_pw:
                    srv.login(smtp_user, smtp_pw)
                srv.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, port, timeout=12) as srv:
                if use_tls:
                    srv.starttls(context=ssl.create_default_context())
                if smtp_user and smtp_pw:
                    srv.login(smtp_user, smtp_pw)
                srv.send_message(msg)
        return True, ''
    except Exception as exc:
        logger.warning(f"Employee notification email error to '{to_addr}': {exc}")
        return False, str(exc)

def _build_unique_username(db, email: str, emp_code: str, full_name: str) -> str:
    """Generates a safe unique username from employee email, code, or name."""
    candidates = []
    if email and '@' in email:
        candidates.append(email.split('@', 1)[0])
    if emp_code:
        candidates.append(emp_code)
    if full_name:
        candidates.append(full_name.replace(' ', '.'))
    base = ''
    for cand in candidates:
        cleaned = re.sub(r'[^A-Za-z0-9._-]+', '', str(cand or '').strip().lower()).strip('._-')
        if len(cleaned) >= 2:
            base = cleaned[:60]
            break
    if not base:
        base = f"emp{secrets.token_hex(3)}"
    candidate = base
    suffix = 1
    while db.execute('SELECT id FROM users WHERE LOWER(username)=LOWER(?)', (candidate,)).fetchone():
        suffix += 1
        candidate = f"{base[:50]}_{suffix}"
    return candidate

def _is_ip_literal(host_only: str) -> bool:
    try:
        ipaddress.ip_address(str(host_only or '').strip().strip('[]'))
        return True
    except ValueError:
        return False


def _normalize_public_base_url(raw: str) -> str:
    val = str(raw or '').strip()
    if not val or any(c in val for c in ('\r', '\n', '\x00', ' ')):
        return ''
    parsed = urllib.parse.urlparse(val)
    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
        return ''
    if parsed.query or parsed.fragment or (parsed.path and parsed.path != '/'):
        return ''
    if '..' in parsed.netloc or '@' in parsed.netloc:
        return ''
    return f"{parsed.scheme}://{parsed.netloc}".rstrip('/')


def _is_trusted_portal_host(host: str) -> bool:
    """Returns True if host is explicitly trusted, private/loopback IP, or configured domain."""
    if not host:
        return False
    host_only = host.split(':')[0].strip().lower()
    if not host_only:
        return False
    if host_only in ('localhost', '127.0.0.1', '::1'):
        return True
    trusted_hosts = {h.strip().lower().split(':')[0] for h in os.getenv('TRUSTED_HOSTS', '').split(',') if h.strip()}
    if host_only in trusted_hosts:
        return True
    for orig in os.getenv('ALLOWED_ORIGINS', '').split(','):
        orig = orig.strip()
        if not orig:
            continue
        parsed = urllib.parse.urlparse(orig if '://' in orig else f'http://{orig}')
        if parsed.hostname and parsed.hostname.lower() == host_only:
            return True
    try:
        ip_obj = ipaddress.ip_address(host_only)
        return bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    except ValueError:
        return False


def _maybe_record_detected_domain(db, candidate_url: str) -> str:
    """Persists auto-detected reverse-proxy domain (non-IP hostname) so emails and /agent.sh reuse it reliably."""
    norm = _normalize_public_base_url(candidate_url)
    if not norm or not db:
        return ''
    parsed = urllib.parse.urlparse(norm)
    hn = (parsed.hostname or '').lower()
    if not hn or hn in ('127.0.0.1', 'localhost') or _is_ip_literal(hn):
        return ''
    restrict_public = os.getenv('RESTRICT_PUBLIC_HTTP', 'true').lower() in ('true', '1', 'yes')
    if parsed.scheme != 'https' and restrict_public:
        return ''
    try:
        prev = _get_system_setting(db, 'detected_public_url', '') or ''
        if prev != norm:
            _set_system_setting(db, 'detected_public_url', norm)
            logger.info(f"Auto-detected public portal domain updated: {norm}")
    except Exception:
        pass
    return norm


def _resolve_app_base_url(db=None, require_trusted_for_unauth: bool = False) -> str:
    """
    Resolves canonical public domain / LAN base URL without exposing blocked public IP:port.
    Priority:
      1) PUBLIC_BASE_URL / APP_BASE_URL env var
      2) Branding 'public_base_url' saved by Super Admin in Settings
      3) Forwarded domain / host header (validated against poisoning on unauth endpoints)
      4) Auto-detected domain stored from authenticated Admin console visits
      5) Private LAN IP fallback only (never public IP:5000 when RESTRICT_PUBLIC_HTTP is enabled)
    """
    try:
        explicit_base = _normalize_public_base_url(os.getenv('PUBLIC_BASE_URL') or os.getenv('APP_BASE_URL') or '')
        if explicit_base:
            return explicit_base

        branding_cfg = _get_branding_settings(db)
        configured_domain = _normalize_public_base_url(branding_cfg.get('public_base_url', ''))
        if configured_domain:
            return configured_domain

        if has_request_context():
            host = _get_validated_host()
            host_only = host.split(':')[0].lower() if host else ''
            port = host.split(':')[1] if ':' in host and host.split(':')[1].isdigit() else os.environ.get('PORT', '5000')
            scheme = 'https' if is_secure_connection() else 'http'

            if host and _is_trusted_portal_host(host) and host_only not in ('127.0.0.1', 'localhost'):
                return f"{scheme}://{host}"

            # Reverse-proxied custom domain (not a raw IP literal like 207.244.240.31)
            if host_only and host_only not in ('127.0.0.1', 'localhost') and not _is_ip_literal(host_only):
                same_origin_ok = False
                for hdr_name in ('Origin', 'Referer'):
                    hdr_val = (request.headers.get(hdr_name) or '').strip()
                    if hdr_val:
                        hp = urllib.parse.urlparse(hdr_val)
                        if hp.netloc and hp.netloc.lower() == host.lower():
                            same_origin_ok = True
                            break
                is_auth_proxy = bool(session.get('user_id') and _is_trusted_proxy(request.remote_addr or ''))
                if (not require_trusted_for_unauth) or is_auth_proxy or same_origin_ok:
                    return f"{scheme}://{host}"

            # If proxy passed localhost Host without X-Forwarded-Host, inspect same-site Origin/Referer domain
            for hdr_name in ('Origin', 'Referer'):
                hdr_val = (request.headers.get(hdr_name) or '').strip()
                if hdr_val:
                    hp = urllib.parse.urlparse(hdr_val)
                    hn = (hp.hostname or '').lower()
                    if hp.scheme in ('http', 'https') and hp.netloc and hn not in ('127.0.0.1', 'localhost') and not _is_ip_literal(hn):
                        return f"{hp.scheme}://{hp.netloc}"

        else:
            port = os.environ.get('PORT', '5000')
            scheme = 'http'

        # Check auto-detected domain persisted from Admin / Remote Agent browser origin
        try:
            if db is not None:
                detected_saved = _normalize_public_base_url(_get_system_setting(db, 'detected_public_url', '') or '')
            else:
                with connect() as _db:
                    detected_saved = _normalize_public_base_url(_get_system_setting(_db, 'detected_public_url', '') or '')
            if detected_saved:
                return detected_saved
        except Exception:
            pass

        env_ip = os.environ.get('HOST_LAN_IP') or os.environ.get('LAN_IP')
        if env_ip and env_ip.strip() and env_ip.strip().lower() != 'auto':
            cleaned_ip = clean(env_ip.strip(), 120)
            return f"{scheme}://{cleaned_ip}" if ':' in cleaned_ip else f"{scheme}://{cleaned_ip}:{port}"

        lan_ip = hd.get_primary_ip()
        restrict_public = os.getenv('RESTRICT_PUBLIC_HTTP', 'true').lower() in ('true', '1', 'yes')
        if lan_ip and lan_ip not in ('127.0.0.1', 'localhost') and (is_local_ip(lan_ip) or not restrict_public):
            return f"{scheme}://{lan_ip}:{port}"

        if has_request_context():
            host = _get_validated_host()
            if host and _is_trusted_portal_host(host):
                return f"{scheme}://{host}"
        return f"{scheme}://127.0.0.1:{port}"
    except Exception:
        return ''


def _get_portal_base_url(db=None) -> str:
    """Resolves safe reachable HTTP(S) origin for emailed password-setup and portal links."""
    return _resolve_app_base_url(db=db, require_trusted_for_unauth=True)

def _provision_and_notify_employee_assignment(db, emp_id=None, assignee_name='', assets_list=None, base_url='') -> dict:
    """
    Ensures a standard read-only Employee Portal account exists for the assigned employee,
    generates a single-use password-setup link if they haven't set one yet, and sends an
    email notification with device details + password-setup/portal link.
    """
    assets_list = [a for a in (assets_list or []) if isinstance(a, dict)]
    emp = _find_employee_row(db, emp_id=emp_id, identifier=assignee_name)
    if not emp:
        return {
            'ok': False,
            'email_status': 'no_employee_record',
            'message': 'Assigned by name only (add employee with email in Employees to enable portal invite emails).',
        }

    emp_email = (emp.get('email') or '').strip()
    emp_name = (emp.get('name') or assignee_name or 'Employee').strip()
    now = datetime.now(UTC).isoformat()

    # Find linked user account by employee_id or email
    user_row = db.execute('SELECT * FROM users WHERE employee_id=? LIMIT 1', (emp['id'],)).fetchone()
    if not user_row and emp_email:
        user_row = db.execute('SELECT * FROM users WHERE LOWER(email)=LOWER(?) LIMIT 1', (emp_email,)).fetchone()
        if user_row and not user_row.get('employee_id'):
            db.execute('UPDATE users SET employee_id=?, updated_at=? WHERE id=?', (emp['id'], now, user_row['id']))

    account_created = False
    if not user_row:
        username = _build_unique_username(db, emp_email, emp.get('employee_code') or '', emp_name)
        temp_pw = secrets.token_urlsafe(24)
        cur = db.execute(
            '''INSERT INTO users (username, full_name, email, password_hash, role, employee_id, is_active, session_version, created_at, updated_at)
               VALUES (?, ?, ?, ?, 'user', ?, 1, 1, ?, ?)''',
            (username, emp_name, emp_email, generate_password_hash(temp_pw), emp['id'], now, now)
        )
        user_row = db.execute('SELECT * FROM users WHERE id=?', (cur.lastrowid,)).fetchone()
        account_created = True
    elif emp_email and (user_row.get('email') or '').strip().lower() != emp_email.lower():
        conflict = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (emp_email, user_row['id'])).fetchone()
        if not conflict:
            db.execute('UPDATE users SET email=?, updated_at=? WHERE id=?', (emp_email, now, user_row['id']))
            user_row = db.execute('SELECT * FROM users WHERE id=?', (user_row['id'],)).fetchone()

    needs_password_setup = account_created or not (user_row.get('last_login_at') or '').strip()
    origin = (base_url or _get_portal_base_url()).rstrip('/')
    portal_url = f"{origin}/portal" if origin else "/portal"
    setup_url = ''
    if needs_password_setup:
        tok = create_password_setup_token(int(user_row['id']), int(user_row.get('session_version') or 1))
        setup_url = f"{origin}/set-password/{tok}" if origin else f"/set-password/{tok}"

    if not emp_email:
        return {
            'ok': True,
            'email_status': 'no_employee_email',
            'username': user_row['username'],
            'account_created': account_created,
            'needs_password_setup': needs_password_setup,
            'set_password_url': setup_url,
            'portal_url': portal_url,
            'message': f"Portal account '{user_row['username']}' ready, but employee has no email address.",
        }

    branding = _get_branding_settings(db)
    app_name = branding.get('app_name') or 'IT Asset Manager'

    dev_lines_txt = []
    dev_rows_html = []
    for a in assets_list:
        dev_name = f"{a.get('manufacturer') or ''} {a.get('model') or ''}".strip() or a.get('device_name') or a.get('asset_type') or 'IT Device'
        sn = a.get('serial_number') or a.get('barcode') or '—'
        cat = a.get('asset_type') or 'Device'
        adate = a.get('assigned_date') or now[:10]
        specs = ' • '.join(x for x in (a.get('cpu'), a.get('ram'), a.get('storage'), a.get('os_name')) if x)
        dev_lines_txt.append(f"  - {dev_name} ({cat}) | S/N: {sn} | Assigned: {adate}" + (f" | {specs}" if specs else ""))
        dev_rows_html.append(
            f"<tr><td style='padding:8px;border:1px solid #E2E8F0;font-weight:600;'>{html_lib.escape(str(dev_name))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(cat))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;font-family:monospace;'>{html_lib.escape(str(sn))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(adate))}</td></tr>"
        )

    subject = f"[{app_name}] Device Assigned to You — Set Up Your Employee Portal" if needs_password_setup else f"[{app_name}] New Device Assigned to Your Account"
    action_block_txt = (
        f"Set your password to activate your Employee Portal access (valid 7 days):\n{setup_url}\n\n"
        if setup_url
        else f"Sign in to view your profile & assigned devices:\n{portal_url}\n\n"
    )
    text_body = (
        f"Hello {emp_name},\n\n"
        f"An IT asset has been assigned to your account in {app_name}.\n\n"
        f"Assigned Device(s):\n" + ("\n".join(dev_lines_txt) or "  - IT Hardware Device") + "\n\n"
        f"Your Portal Login:\n"
        f"  Username: {user_row['username']}\n"
        f"  Email   : {emp_email}\n"
        f"  Access  : Read-Only Employee Portal\n\n"
        + action_block_txt +
        f"Portal URL: {portal_url}\n"
    )

    cta_url = setup_url or portal_url
    cta_label = "Set Your Password & Open Portal" if setup_url else "Open Employee Portal"
    safe_app_name = html_lib.escape(str(app_name))
    safe_emp_name = html_lib.escape(str(emp_name))
    safe_username = html_lib.escape(str(user_row['username']))
    safe_emp_email = html_lib.escape(str(emp_email))
    safe_cta_url = html_lib.escape(str(cta_url), quote=True)
    safe_cta_label = html_lib.escape(str(cta_label))
    html_body = (
        f"<div style='font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;color:#0F172A;'>"
        f"<h2 style='margin-bottom:8px;'>{safe_app_name} — Device Assignment</h2>"
        f"<p>Hello <strong>{safe_emp_name}</strong>,</p>"
        f"<p>The following IT device(s) have been assigned to you:</p>"
        f"<table style='width:100%;border-collapse:collapse;margin:14px 0;font-size:13px;'>"
        f"<thead><tr style='background:#F8FAFC;'><th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Device</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Type</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Serial / Tag</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Assigned</th></tr></thead>"
        f"<tbody>{''.join(dev_rows_html)}</tbody></table>"
        f"<p style='font-size:13px;background:#F8FAFC;padding:10px 12px;border:1px solid #E2E8F0;border-radius:6px;'>"
        f"<strong>Username:</strong> {safe_username} &bull; <strong>Email:</strong> {safe_emp_email}</p>"
        f"<p style='margin:18px 0;'><a href='{safe_cta_url}' style='display:inline-block;background:#2563EB;color:#FFFFFF;"
        f"text-decoration:none;font-weight:600;padding:10px 18px;border-radius:6px;'>{safe_cta_label}</a></p>"
        f"<p style='font-size:12px;color:#64748B;'>Or open: {safe_cta_url}</p>"
        f"</div>"
    )

    smtp_cfg = _load_smtp_config(db)
    if not (smtp_cfg.get('smtp_host') or '').strip():
        return {
            'ok': True,
            'email_to': emp_email,
            'email_status': 'smtp_not_configured',
            'username': user_row['username'],
            'account_created': account_created,
            'needs_password_setup': needs_password_setup,
            'set_password_url': setup_url,
            'portal_url': portal_url,
            'message': f"Account '{user_row['username']}' created/linked, but SMTP is not configured in Settings. Share the setup link manually.",
        }

    # Dispatch SMTP asynchronously so API assign/save completes without network latency
    def _bg_send():
        _send_smtp_email_sync(smtp_cfg, emp_email, subject, text_body, html_body)

    threading.Thread(target=_bg_send, daemon=True).start()
    return {
        'ok': True,
        'email_to': emp_email,
        'email_status': 'queued',
        'username': user_row['username'],
        'account_created': account_created,
        'needs_password_setup': needs_password_setup,
        'set_password_url': setup_url,
        'portal_url': portal_url,
        'message': f"Notification & password setup link emailed to {emp_email}.",
    }

def _notify_employee_deassignment(db, emp_id=None, assignee_name='', assets_list=None, new_status='Available', reason='deassigned', base_url='') -> dict:
    """Sends a notification email when an IT asset is deassigned or reassigned away from an employee."""
    assets_list = [a for a in (assets_list or []) if isinstance(a, dict)]
    emp = _find_employee_row(db, emp_id=emp_id, identifier=assignee_name)
    emp_name = (emp.get('name') if emp else '') or (assignee_name or 'Employee').strip()
    emp_email = (emp.get('email') if emp else '') or ''

    if not emp_email and emp_id:
        urow = db.execute('SELECT email FROM users WHERE employee_id=? LIMIT 1', (emp_id,)).fetchone()
        if urow and urow.get('email'):
            emp_email = str(urow['email']).strip()
    if not emp_email and emp_name:
        urow = db.execute(
            'SELECT email FROM users WHERE LOWER(full_name)=LOWER(?) OR LOWER(username)=LOWER(?) LIMIT 1',
            (emp_name, emp_name)
        ).fetchone()
        if urow and urow.get('email'):
            emp_email = str(urow['email']).strip()

    emp_email = str(emp_email).strip()
    if not emp_email:
        return {
            'ok': False,
            'email_status': 'no_employee_email',
            'message': f"Device deassigned from {emp_name} (no email address on record).",
        }

    now_date = datetime.now(UTC).strftime('%Y-%m-%d')
    branding = _get_branding_settings(db)
    app_name = branding.get('app_name') or 'IT Asset Manager'
    origin = (base_url or _get_portal_base_url()).rstrip('/')
    portal_url = f"{origin}/portal" if origin else "/portal"

    dev_lines_txt = []
    dev_rows_html = []
    for a in assets_list:
        dev_name = f"{a.get('manufacturer') or ''} {a.get('model') or ''}".strip() or a.get('device_name') or a.get('asset_type') or 'IT Device'
        sn = a.get('serial_number') or a.get('barcode') or '—'
        cat = a.get('asset_type') or 'Device'
        dev_lines_txt.append(f"  - {dev_name} ({cat}) | S/N: {sn} | Status: {new_status} | Date: {now_date}")
        dev_rows_html.append(
            f"<tr><td style='padding:8px;border:1px solid #E2E8F0;font-weight:600;'>{html_lib.escape(str(dev_name))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(cat))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;font-family:monospace;'>{html_lib.escape(str(sn))}</td>"
            f"<td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(new_status))}</td></tr>"
        )

    action_phrase = 'reassigned to another user' if reason == 'reassigned' else 'deassigned from your account'
    subject = f"[{app_name}] Device Unassigned From Your Account"
    text_body = (
        f"Hello {emp_name},\n\n"
        f"The following IT device(s) have been {action_phrase} in {app_name}:\n\n"
        + ("\n".join(dev_lines_txt) or "  - IT Hardware Device")
        + f"\n\nYou can review your remaining assigned assets anytime in the Employee Portal:\n{portal_url}\n"
    )
    safe_app_name = html_lib.escape(str(app_name))
    safe_emp_name = html_lib.escape(str(emp_name))
    safe_action_phrase = html_lib.escape(str(action_phrase))
    safe_portal_url = html_lib.escape(str(portal_url), quote=True)
    html_body = (
        f"<div style='font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;color:#0F172A;'>"
        f"<h2 style='margin-bottom:8px;'>{safe_app_name} — Device Unassigned</h2>"
        f"<p>Hello <strong>{safe_emp_name}</strong>,</p>"
        f"<p>The following IT device(s) have been {safe_action_phrase}:</p>"
        f"<table style='width:100%;border-collapse:collapse;margin:14px 0;font-size:13px;'>"
        f"<thead><tr style='background:#F8FAFC;'><th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Device</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Type</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>Serial / Tag</th>"
        f"<th style='padding:8px;border:1px solid #E2E8F0;text-align:left;'>New Status</th></tr></thead>"
        f"<tbody>{''.join(dev_rows_html)}</tbody></table>"
        f"<p style='margin:18px 0;'><a href='{safe_portal_url}' style='display:inline-block;background:#2563EB;color:#FFFFFF;"
        f"text-decoration:none;font-weight:600;padding:10px 18px;border-radius:6px;'>Open Employee Portal</a></p>"
        f"</div>"
    )

    smtp_cfg = _load_smtp_config(db)
    if not (smtp_cfg.get('smtp_host') or '').strip():
        return {
            'ok': True,
            'email_to': emp_email,
            'email_status': 'smtp_not_configured',
            'message': f"Device deassigned from {emp_name} (SMTP not configured in Settings).",
        }

    threading.Thread(
        target=lambda: _send_smtp_email_sync(smtp_cfg, emp_email, subject, text_body, html_body),
        daemon=True,
    ).start()
    security_logger.info(f"EMPLOYEE_DEASSIGN_EMAIL_SENT emp='{emp_name}' to='{emp_email}' reason='{reason}' by='{get_current_actor()}'")
    return {
        'ok': True,
        'email_to': emp_email,
        'email_status': 'queued',
        'message': f"Deassignment email sent to {emp_email}.",
    }

@app.get('/api/health')
def health_check():
    try:
        with connect() as db:
            db.execute('SELECT 1')
        return jsonify(status='healthy', ok=True, database='connected')
    except Exception as e:
        logger.error(f"Health check probe failed: {e}")
        return jsonify(status='unhealthy', ok=False, error='Database connectivity check failed'), 503

@app.get('/api/network-ip')
@require_admin
def get_network_ip():
    """Returns and syncs the auto-detected public domain or active LAN origin for emails and Remote Agent commands."""
    raw_origin = request.args.get('origin', '').strip()
    norm_origin = _normalize_public_base_url(raw_origin)
    with connect() as db:
        if norm_origin:
            _maybe_record_detected_domain(db, norm_origin)
        resolved_url = _resolve_app_base_url(db=db, require_trusted_for_unauth=False)
        _maybe_record_detected_domain(db, resolved_url)
    parsed = urllib.parse.urlparse(resolved_url) if resolved_url else None
    detected_host = (parsed.netloc if parsed and parsed.netloc else '') or hd.get_primary_ip()
    is_domain = bool(parsed and parsed.hostname and not _is_ip_literal(parsed.hostname) and parsed.hostname.lower() != 'localhost')
    return jsonify({
        'ip': detected_host,
        'url': resolved_url,
        'is_domain': is_domain,
    })

@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Self-service password reset request page (supports email or username)."""
    if request.method in ('GET', 'HEAD'):
        return render_template(
            'forgot_password.html',
            error=None,
            sent=False,
            identifier='',
            csrf_token=get_csrf_token(),
        )

    if not _verify_csrf_token(request.form.get('_csrf_token', '')):
        return render_template(
            'forgot_password.html',
            error='Session expired or invalid security token. Please try again.',
            sent=False,
            identifier=str(request.form.get('identifier') or '').strip(),
            csrf_token=get_csrf_token(),
        ), 403

    client_ip = get_client_ip()
    allowed, _, retry_after = _check_rate_limit(f"fpwd:{client_ip}", limit=5, window_sec=300)
    if not allowed:
        return render_template(
            'forgot_password.html',
            error=f"Too many password reset requests. Please try again in {max(1, (retry_after + 59) // 60)} minute(s).",
            sent=False,
            identifier=str(request.form.get('identifier') or '').strip(),
            csrf_token=get_csrf_token(),
        ), 429

    ident = str(request.form.get('identifier') or '').strip()
    if not ident:
        return render_template(
            'forgot_password.html',
            error='Please enter your registered email address or username.',
            sent=False,
            identifier='',
            csrf_token=get_csrf_token(),
        ), 400

    with connect() as db:
        urow = db.execute(
            '''SELECT u.*, e.email AS emp_email, e.name AS emp_name
               FROM users u
               LEFT JOIN employees e ON e.id = u.employee_id
               WHERE LOWER(u.username)=LOWER(?)
                  OR (u.email IS NOT NULL AND u.email != '' AND LOWER(u.email)=LOWER(?))
                  OR (e.email IS NOT NULL AND e.email != '' AND LOWER(e.email)=LOWER(?))
               LIMIT 1''',
            (ident, ident, ident)
        ).fetchone()
        if not urow:
            emp_only = _find_employee_row(db, identifier=ident)
            if emp_only and (emp_only.get('email') or '').strip():
                emp_mail = str(emp_only['email']).strip()
                uname_new = _build_unique_username(db, emp_mail, emp_only.get('employee_code') or '', emp_only.get('name') or '')
                now_ts = datetime.now(UTC).isoformat()
                cur_new = db.execute(
                    '''INSERT INTO users (username, full_name, email, password_hash, role, employee_id, is_active, session_version, created_at, updated_at)
                       VALUES (?, ?, ?, ?, 'user', ?, 1, 1, ?, ?)''',
                    (uname_new, emp_only.get('name') or uname_new, emp_mail, generate_password_hash(secrets.token_urlsafe(24)), emp_only['id'], now_ts, now_ts)
                )
                urow = db.execute(
                    '''SELECT u.*, e.email AS emp_email, e.name AS emp_name
                       FROM users u LEFT JOIN employees e ON e.id = u.employee_id WHERE u.id=?''',
                    (cur_new.lastrowid,)
                ).fetchone()

        if urow and urow.get('is_active', 1):
            emp_email_clean = (urow.get('emp_email') or '').strip()
            usr_email_clean = (urow.get('email') or '').strip()
            target_email = (emp_email_clean or usr_email_clean).strip()
            if emp_email_clean and emp_email_clean.lower() != usr_email_clean.lower():
                conflict = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (emp_email_clean, urow['id'])).fetchone()
                if not conflict:
                    db.execute('UPDATE users SET email=?, updated_at=? WHERE id=?', (emp_email_clean, datetime.now(UTC).isoformat(), urow['id']))
            if target_email:
                tok = create_password_setup_token(int(urow['id']), int(urow.get('session_version') or 1), ttl_seconds=3600)
                origin = _get_portal_base_url().rstrip('/')
                reset_url = f"{origin}/set-password/{tok}" if origin else f"/set-password/{tok}"
                branding = _get_branding_settings(db)
                app_name = branding.get('app_name') or 'IT Asset Manager'
                display_name = urow.get('full_name') or urow.get('emp_name') or urow['username']
                subject = f"[{app_name}] Reset Your Password"
                text_body = (
                    f"Hello {display_name},\n\n"
                    f"We received a request to reset the password for your {app_name} account.\n\n"
                    f"Username: {urow['username']}\n"
                    f"Email   : {target_email}\n\n"
                    f"Reset your password using this single-use link (valid for 1 hour):\n{reset_url}\n\n"
                    f"If you did not request this, you can safely ignore this email.\n"
                )
                safe_app_name = html_lib.escape(str(app_name))
                safe_display_name = html_lib.escape(str(display_name))
                safe_reset_url = html_lib.escape(str(reset_url), quote=True)
                safe_username = html_lib.escape(str(urow['username']))
                html_body = (
                    f"<div style='font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;color:#0F172A;'>"
                    f"<h2>{safe_app_name} — Password Reset</h2>"
                    f"<p>Hello <strong>{safe_display_name}</strong>,</p>"
                    f"<p>Use the button below to reset your password (single-use link, valid for 1 hour):</p>"
                    f"<p style='margin:18px 0;'><a href='{safe_reset_url}' style='display:inline-block;background:#2563EB;color:#FFFFFF;"
                    f"text-decoration:none;font-weight:600;padding:10px 18px;border-radius:6px;'>Reset Password</a></p>"
                    f"<p style='font-size:12px;color:#64748B;'>Username: {safe_username} &bull; Link: {safe_reset_url}</p>"
                    f"</div>"
                )
                smtp_cfg = _load_smtp_config(db)
                if (smtp_cfg.get('smtp_host') or '').strip():
                    threading.Thread(
                        target=lambda: _send_smtp_email_sync(smtp_cfg, target_email, subject, text_body, html_body),
                        daemon=True
                    ).start()
                    security_logger.info(f"PASSWORD_RESET_EMAIL_SENT user='{urow['username']}' to='{target_email}' ip='{client_ip}'")
                else:
                    security_logger.warning(f"PASSWORD_RESET_SKIPPED_NO_SMTP user='{urow['username']}' to='{target_email}' ip='{client_ip}'")

    return render_template(
        'forgot_password.html',
        error=None,
        sent=True,
        identifier=ident,
        csrf_token=get_csrf_token(),
    )


@app.route('/set-password/<token>', methods=['GET', 'POST'])
def set_password_via_link(token):
    """Single-use password setup page opened from an employee assignment email."""
    parsed = verify_password_setup_token(token)
    if not parsed:
        return render_template(
            'set_password.html',
            token=token,
            invalid_reason='This password setup link is invalid or has expired. Ask your IT Admin to resend an assignment or reset link.',
            user_info=None,
            assigned_devices=[],
            error=None,
            csrf_token=get_csrf_token(),
        ), 400

    uid, tok_sv = parsed
    with connect() as db:
        urow = db.execute('SELECT * FROM users WHERE id=? LIMIT 1', (uid,)).fetchone()
        if not urow or not urow.get('is_active', 1) or int(urow.get('session_version') or 1) != tok_sv:
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason='This password setup link has already been used or deactivated. Sign in with your password instead.',
                user_info=None,
                assigned_devices=[],
                error=None,
                csrf_token=get_csrf_token(),
            ), 400

        ctx_tmp = {
            'id': urow['id'],
            'username': urow['username'],
            'full_name': urow.get('full_name') or urow['username'],
            'email': urow.get('email') or '',
            'role': urow.get('role') or 'user',
            'employee_id': urow.get('employee_id'),
            'is_reset': bool((urow.get('last_login_at') or '').strip()),
        }
        scope_sql, scope_params = build_user_scope_sql(db, {**ctx_tmp, 'role': 'user'})
        dev_rows = db.execute(f'SELECT id, manufacturer, model, asset_type, serial_number, barcode, assigned_date FROM assets WHERE 1=1{scope_sql} ORDER BY id DESC', scope_params).fetchall()

        if request.method in ('GET', 'HEAD'):
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason=None,
                user_info=ctx_tmp,
                assigned_devices=[dict(r) for r in dev_rows],
                error=None,
                csrf_token=get_csrf_token(),
            )

        client_ip = get_client_ip()
        allowed, _, retry_after = _check_rate_limit(f"setpwd:{client_ip}", limit=10, window_sec=300)
        if not allowed:
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason=None,
                user_info=ctx_tmp,
                assigned_devices=[dict(r) for r in dev_rows],
                error=f'Too many password attempts. Please wait {max(1, int(retry_after or 60))} seconds and try again.',
                csrf_token=get_csrf_token(),
            ), 429

        if not _verify_csrf_token(request.form.get('_csrf_token', '')):
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason=None,
                user_info=ctx_tmp,
                assigned_devices=[dict(r) for r in dev_rows],
                error='Session expired. Please reload this link and submit again.',
                csrf_token=get_csrf_token(),
            ), 403

        new_pw = str(request.form.get('password') or '').strip()
        confirm_pw = str(request.form.get('confirm_password') or '').strip()
        pw_err = validate_password_strength(new_pw)
        if pw_err:
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason=None,
                user_info=ctx_tmp,
                assigned_devices=[dict(r) for r in dev_rows],
                error=pw_err,
                csrf_token=get_csrf_token(),
            ), 400
        if new_pw != confirm_pw:
            return render_template(
                'set_password.html',
                token=token,
                invalid_reason=None,
                user_info=ctx_tmp,
                assigned_devices=[dict(r) for r in dev_rows],
                error='Passwords do not match. Please enter the same password twice.',
                csrf_token=get_csrf_token(),
            ), 400

        now = datetime.now(UTC).isoformat()
        new_sv = int(urow.get('session_version') or 1) + 1
        db.execute(
            'UPDATE users SET password_hash=?, session_version=?, updated_at=? WHERE id=?',
            (generate_password_hash(new_pw), new_sv, now, uid)
        )
        fresh_user = db.execute('SELECT * FROM users WHERE id=?', (uid,)).fetchone()

    _complete_login_session(dict(fresh_user), get_client_ip())
    security_logger.info(f"PASSWORD_SETUP_COMPLETED user='{fresh_user['username']}' ip='{get_client_ip()}'")
    return redirect('/portal')


@app.get('/portal')
def employee_portal():
    """Dedicated strictly read-only Employee Self-Service Portal."""
    if not is_admin_authenticated():
        return redirect('/login?next=/portal')
    ctx = get_current_user_context()
    current_user = serialize_user_context(ctx)
    return render_template(
        'portal.html',
        current_user=current_user,
        csrf_token=get_csrf_token(),
    )


@app.get('/api/portal/me')
@protected
def get_employee_portal_data():
    """Returns read-only profile details, assigned devices, and assigned licenses for the signed-in employee."""
    ctx = get_current_user_context()
    with connect() as db:
        emp = None
        if ctx.get('employee_id'):
            emp = db.execute('SELECT * FROM employees WHERE id=? LIMIT 1', (ctx['employee_id'],)).fetchone()
        if not emp and ctx.get('email'):
            emp = db.execute('SELECT * FROM employees WHERE LOWER(email)=LOWER(?) LIMIT 1', (ctx['email'],)).fetchone()
        if not emp and (ctx.get('full_name') or ctx.get('username')):
            emp = _find_employee_row(db, identifier=ctx.get('full_name') or ctx.get('username'))

        scope_ctx = {**ctx, 'role': 'user'}
        scope_sql, scope_params = build_user_scope_sql(db, scope_ctx)
        asset_rows = db.execute(f'SELECT * FROM assets WHERE 1=1{scope_sql} ORDER BY id ASC', scope_params).fetchall()
        devices = [serialize_asset(r) for r in asset_rows]
        attach_employee_details(db, devices)

        # Fetch software licenses assigned to this employee/user (read-only)
        licenses = []
        try:
            emp_ids, names = get_user_match_identifiers(db, scope_ctx)
            lic_parts = []
            lic_params = []
            if emp_ids:
                ph = ','.join(['?'] * len(emp_ids))
                lic_parts.append(f'la.employee_id IN ({ph})')
                lic_params.extend(emp_ids)
            if names:
                ph = ','.join(['?'] * len(names))
                lic_parts.append(f'LOWER(TRIM(la.assigned_to)) IN ({ph})')
                lic_params.extend(names)
            if lic_parts:
                lic_rows = db.execute(
                    f'''SELECT sl.software_name, sl.vendor, sl.license_type, sl.renewal_date,
                               la.assigned_date, la.notes
                        FROM license_assignments la
                        JOIN software_licenses sl ON sl.id = la.license_id
                        WHERE ({' OR '.join(lic_parts)})
                        ORDER BY sl.software_name ASC''',
                    lic_params
                ).fetchall()
                licenses = [dict(r) for r in lic_rows]
        except Exception:
            licenses = []

        handover_requests = []
        try:
            hr_parts = []
            hr_params = []
            asset_ids = [int(d['id']) for d in devices if d.get('id')]
            if asset_ids:
                ph = ','.join(['?'] * len(asset_ids))
                hr_parts.append(f'hr.asset_id IN ({ph})')
                hr_params.extend(asset_ids)
            if emp and emp.get('id'):
                hr_parts.append('hr.employee_id = ?')
                hr_params.append(int(emp['id']))
            if ctx.get('id'):
                hr_parts.append('hr.requested_by_user_id = ?')
                hr_params.append(int(ctx['id']))
            if hr_parts:
                hr_rows = db.execute(
                    f'''SELECT hr.*, a.serial_number, a.barcode, a.manufacturer, a.model, a.device_name, a.asset_type, a.status AS asset_status
                        FROM handover_requests hr
                        LEFT JOIN assets a ON a.id = hr.asset_id
                        WHERE ({' OR '.join(hr_parts)})
                        ORDER BY hr.id DESC LIMIT 50''',
                    hr_params
                ).fetchall()
                handover_requests = [dict(r) for r in hr_rows]
        except Exception:
            handover_requests = []

        user_row = None
        if ctx.get('id'):
            user_row = db.execute('SELECT username, full_name, email, role, last_login_at, created_at FROM users WHERE id=?', (ctx['id'],)).fetchone()

    return jsonify(
        ok=True,
        read_only=True,
        user=dict(user_row) if user_row else serialize_user_context(ctx),
        employee=dict(emp) if emp else None,
        devices=devices,
        licenses=licenses,
        handover_requests=handover_requests,
    )


@app.get('/api/agent/enrollment-token')
@require_admin
def issue_agent_enrollment_token():
    """Issues a short-lived (30m) enrollment token + simple 6-char short link code."""
    tok = create_enrollment_token(ttl_seconds=1800)
    short_code = create_short_enroll_code(tok, ttl_seconds=1800)
    security_logger.info(f"ENROLLMENT_TOKEN_ISSUED by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, token=tok, short_code=short_code, expires_in=1800)

def _resolve_agent_script_token(short_code: str = '') -> str:
    """Returns a short-lived enrollment token from short_code, ?enroll token, or active admin session; never exposes ASSET_API_KEY."""
    if short_code:
        tok_from_code = resolve_short_enroll_code(short_code)
        if tok_from_code:
            return tok_from_code
    cand = request.args.get('enroll', '').strip()
    if cand and verify_enrollment_token(cand) and _SAFE_URL_TOKEN_RE.match(cand):
        return cand
    ctx = get_current_user_context()
    if ctx and ctx.get('role') in ('admin', 'super_admin'):
        tok = create_enrollment_token(ttl_seconds=1800)
        return tok if _SAFE_URL_TOKEN_RE.match(tok) else ''
    return ''

@app.get('/agent.py')
def serve_agent_py():
    return send_from_directory('static', 'agent.py', mimetype='text/x-python')

def _get_safe_request_origin_url() -> str:
    return _resolve_app_base_url(require_trusted_for_unauth=False)

@app.get('/sh/<code>')
def serve_short_agent_sh(code):
    return serve_agent_sh(short_code=code)

@app.get('/ps/<code>')
def serve_short_agent_ps1(code):
    return serve_agent_ps1(short_code=code)

@app.get('/e/<code>')
def serve_short_agent_auto(code):
    ua = (request.headers.get('User-Agent') or '').lower()
    if 'powershell' in ua or 'windows' in ua:
        return serve_agent_ps1(short_code=code)
    return serve_agent_sh(short_code=code)

@app.get('/agent.sh')
def serve_agent_sh(short_code: str = ''):
    server_url = _get_safe_request_origin_url()
    api_key = _resolve_agent_script_token(short_code=short_code)
    script = f"""#!/usr/bin/env bash
# IT Asset Manager — Automated Hardware Discovery Agent (macOS / Ubuntu / Linux)
# Pre-configured for server: {server_url}

set -e

SERVER="{server_url}"
KEY="{api_key}"
EXTRA_ARGS=()

while [[ "$#" -gt 0 ]]; do
    case $1 in
        --key) KEY="$2"; shift ;;
        --server) SERVER="$2"; shift ;;
        *) EXTRA_ARGS+=("$1") ;;
    esac
    shift
done

PYTHON_BIN=$(command -v python3 || command -v python || true)
if [ -z "$PYTHON_BIN" ]; then
    echo "❌ Error: Python 3 was not found on this system."
    if [[ "$(uname -s)" == "Darwin" ]]; then
        echo "💡 On macOS, run: xcode-select --install (or install python3 via brew)"
    else
        echo "💡 On Ubuntu/Linux, run: sudo apt update && sudo apt install -y python3"
    fi
    exit 1
fi

TMP_SCRIPT=$(mktemp /tmp/asset_agent_XXXXXX.py)
trap 'rm -f "$TMP_SCRIPT"' EXIT

echo "⚡ Enrolling device to $SERVER..."
curl -fsSL --connect-timeout 5 --max-time 15 "$SERVER/agent.py" -o "$TMP_SCRIPT"
"$PYTHON_BIN" "$TMP_SCRIPT" --server "$SERVER" --key "$KEY" "${{EXTRA_ARGS[@]}}"
"""
    return script, 200, {'Content-Type': 'text/x-shellscript'}

@app.get('/agent.ps1')
def serve_agent_ps1(short_code: str = ''):
    server_url = _get_safe_request_origin_url()
    api_key = _resolve_agent_script_token(short_code=short_code)
    script = f"""# IT Asset Manager — Automated Hardware Discovery Agent (Windows PowerShell)
# Pre-configured for server: {server_url}
param(
    [string]$Server = "{server_url}",
    [string]$Key = "{api_key}",
    [string]$Assigned = "",
    [string]$Department = "IT",
    [string]$Location = "Office",
    [switch]$InstallTask
)

$ErrorActionPreference = "Stop"
Write-Host "⚡ Inspecting Motherboard, CPU, RAM, Storage (SSD/NVMe), Serial, Device Name & User..." -ForegroundColor Cyan

try {{
    $hostname = $env:COMPUTERNAME
    $currentUser = $env:USERNAME
    if (-not $Assigned) {{ $Assigned = $currentUser }}

    # Serial Number / Service Tag + Motherboard (single WMI query)
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $board = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue
    $serial = $bios.SerialNumber
    if (-not $serial -or $serial -match "To be filled|Default|None") {{
        $serial = $board.SerialNumber
    }}
    if (-not $serial -or $serial -match "To be filled|Default|None") {{
        $serial = "WIN-$hostname"
    }}

    # Manufacturer & Model
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $mfg = if ($cs.Manufacturer) {{ $cs.Manufacturer.Trim() }} else {{ "PC" }}
    $model = if ($cs.Model) {{ $cs.Model.Trim() }} else {{ $hostname }}

    # Chassis / Asset Type
    $assetType = "Laptop"
    $chassis = (Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue).ChassisTypes
    if ($chassis -contains 3 -or $chassis -contains 4 -or $chassis -contains 6 -or $chassis -contains 7) {{
        $assetType = "Desktop"
    }} elseif ($chassis -contains 17 -or $chassis -contains 23) {{
        $assetType = "Server"
    }}

    # Motherboard details (reusing $board)
    $boardMfg = if ($board.Manufacturer) {{ $board.Manufacturer.Trim() }} else {{ "" }}
    $boardProd = if ($board.Product) {{ $board.Product.Trim() }} else {{ "" }}
    $boardSerial = if ($board.SerialNumber) {{ $board.SerialNumber.Trim() }} else {{ "" }}
    $biosVer = if ($bios.SMBIOSBIOSVersion) {{ $bios.SMBIOSBIOSVersion.Trim() }} else {{ "" }}

    $mb = "$boardMfg $boardProd".Trim()
    if (-not $mb) {{ $mb = "Motherboard" }}
    if ($biosVer) {{ $mb += " (BIOS $biosVer)" }}
    if ($boardSerial -and $boardSerial -notmatch "To be filled|Default") {{ $mb += " (S/N: $boardSerial)" }}

    # Processor (CPU)
    $proc = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $cpu = if ($proc.Name) {{ ($proc.Name -replace '\\s+', ' ').Trim() }} else {{ "Multi-Core Processor" }}
    $cores = $proc.NumberOfCores
    $threads = $proc.NumberOfLogicalProcessors
    if ($cores -and $threads) {{
        $cpu += " ($cores Cores, $threads Threads)"
    }}

    # Memory (RAM)
    $totalRamBytes = [double]($cs.TotalPhysicalMemory)
    $rawGb = [math]::Round($totalRamBytes / 1GB, 1)
    $normGb = 16
    $standards = @(2, 4, 8, 12, 16, 24, 32, 48, 64, 96, 128)
    $minDiff = 9999
    foreach ($s in $standards) {{
        $diff = [math]::Abs($rawGb - $s)
        if ($diff -lt $minDiff) {{
            $minDiff = $diff
            $normGb = $s
        }}
    }}
    $ram = "$normGb GB RAM"
    $memModules = Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue
    $ramVendors = @()
    $ramSerials = @()
    if ($memModules) {{
        foreach ($m in $memModules) {{
            if ($m.Manufacturer -and $m.Manufacturer -notmatch "Unknown|None|To be filled") {{ $ramVendors += $m.Manufacturer.Trim() }}
            if ($m.SerialNumber -and $m.SerialNumber -notmatch "Unknown|None|00000000|To be filled") {{ $ramSerials += $m.SerialNumber.Trim() }}
        }}
    }}
    $ramVendor = if ($ramVendors.Count -gt 0) {{ ($ramVendors | Select-Object -Unique) -join " / " }} else {{ "Crucial / Micron" }}
    $ramSerial = if ($ramSerials.Count -gt 0) {{ ($ramSerials | Select-Object -Unique) -join " / " }} else {{ "N/A" }}

    # Storage (Physical SSD / NVMe / HDD) - Support Single and Multi-Disk setups
    $disks = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)
    $physDisks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)

    $diskList = @()
    $vendorList = @()
    $modelList = @()
    $serialList = @()
    $sizeList = @()

    foreach ($d in $disks) {{
        $rawModel = if ($d.Model) {{ ($d.Model -replace '\\s+', ' ').Trim() }} else {{ "Disk" }}
        $rawMfg = if ($d.Manufacturer) {{ $d.Manufacturer.Trim() }} else {{ "" }}
        $rawSn = if ($d.SerialNumber) {{ $d.SerialNumber.Trim() }} else {{ "" }}

        # Match with PhysicalDisk for media type (SSD/HDD) and hardware serial
        $pd = $physDisks | Where-Object {{
            ($_.DeviceId -and $d.DeviceID -match "$($_.DeviceId)$") -or
            ($_.SerialNumber -and $rawSn -and $_.SerialNumber.Trim() -eq $rawSn) -or
            ($_.FriendlyName -and $_.FriendlyName.Trim() -eq $rawModel)
        }} | Select-Object -First 1

        if ($pd) {{
            if ($pd.Manufacturer -and $pd.Manufacturer -notmatch "\\(Standard|Generic|Unknown|None|To be filled") {{
                $rawMfg = $pd.Manufacturer.Trim()
            }}
            if (-not $rawSn -and $pd.SerialNumber) {{
                $rawSn = $pd.SerialNumber.Trim()
            }}
        }}

        # Size calculation
        $rawBytes = [double]($d.Size)
        $sizeGb = [math]::Round($rawBytes / 1GB)
        $sizeStr = if ($sizeGb -ge 900 -and $sizeGb -le 1050) {{ "1 TB" }} elseif ($sizeGb -gt 1800 -and $sizeGb -le 2100) {{ "2 TB" }} else {{ "$sizeGb GB" }}

        # Media type (SSD vs HDD)
        $media = "Disk"
        if ($pd -and $pd.MediaType) {{
            $mType = "$($pd.MediaType)".ToUpper()
            if ($mType -eq "SSD") {{ $media = "SSD" }}
            elseif ($mType -eq "HDD") {{ $media = "HDD" }}
        }}
        if ($media -eq "Disk") {{
            $dmUpper = "$rawMfg $rawModel".ToUpper()
            if ($dmUpper -match "SSD|NVME|FAST|M\\.2|EMMC") {{ $media = "SSD" }}
            elseif ($dmUpper -match "MQ0|WD\\d{{2,4}}|ST\\d{{3,4}}|BARRACUDA|SPINPOINT|5400|7200") {{ $media = "HDD" }}
            else {{ $media = "SSD" }}
        }}

        # Smart Manufacturer Detection for SSD and HDD
        $dm = "$rawMfg $rawModel".ToUpper()
        $v = ""
        if ($dm -match "TOSHIBA|KIOXIA|KBG|THNS|MQ0") {{ $v = "Toshiba" }}
        elseif ($dm -match "SAMSUNG|MZVL|MZNT|MZ7|MZ8|980 PRO|970 EVO|990 PRO") {{ $v = "Samsung" }}
        elseif ($dm -match "WDC|WD |WESTERN DIGITAL|SN520|SN530|SN550|SN570|SN740|SN750|SN770|SN850|WD10|WD50") {{ $v = "Western Digital" }}
        elseif ($dm -match "SEAGATE|ST\\d{{3,4}}|BARRACUDA|FIRECUDA") {{ $v = "Seagate" }}
        elseif ($dm -match "CRUCIAL|MICRON|MTFD|CT\\d{{3,4}}") {{ $v = "Crucial / Micron" }}
        elseif ($dm -match "KINGSTON|SA400|SKC|OM8P|SNV2|SNV3") {{ $v = "Kingston" }}
        elseif ($dm -match "SKHYNIX|SK HYNIX|HYNIX|HFM|HFS|PC711|BC711|BC511") {{ $v = "SK Hynix" }}
        elseif ($dm -match "SANDISK|SDSS") {{ $v = "SanDisk" }}
        elseif ($dm -match "INTEL|MEMPEK|SSDPE") {{ $v = "Intel" }}
        elseif ($dm -match "ADATA|SX8200|SU650|SU800") {{ $v = "ADATA" }}
        elseif ($dm -match "CORSAIR|FORCE MP") {{ $v = "Corsair" }}
        elseif ($dm -match "SOLIDIGM") {{ $v = "Solidigm" }}
        elseif ($dm -match "LEXAR") {{ $v = "Lexar" }}
        elseif ($dm -match "TRANSCEND") {{ $v = "Transcend" }}
        elseif ($dm -match "PNY") {{ $v = "PNY" }}
        elseif ($dm -match "TEAMGROUP|TEAM ") {{ $v = "TeamGroup" }}
        elseif ($rawMfg -and $rawMfg -notmatch "\\(Standard|Generic|Unknown|None|To be filled") {{ $v = $rawMfg }}
        else {{
            $fw = ($rawModel -split '\\s+')[0]
            if ($fw -and $fw.Length -gt 2 -and $fw -notmatch "^\\d|\\d+(GB|TB)|NVME|SSD|SCSI|DISK|GENERIC") {{
                $v = $fw
            }} else {{
                $v = "OEM $media"
            }}
        }}

        $vendorList += $v
        $modelList += $rawModel
        if ($rawSn -and $rawSn -notmatch "00000000|None|Default") {{ $serialList += $rawSn }}
        $sizeList += "$sizeStr $media"
        $diskList += "$sizeStr $media ($v - $rawModel)"
    }}

    $storage = if ($diskList.Count -gt 0) {{ $diskList -join " + " }} else {{ "512 GB SSD" }}
    $storageVendor = if ($vendorList.Count -gt 0) {{ ($vendorList | Select-Object -Unique) -join " / " }} else {{ "OEM SSD" }}
    $storageModel = if ($modelList.Count -gt 0) {{ $modelList -join " + " }} else {{ "NVMe / SSD" }}
    $storageSerial = if ($serialList.Count -gt 0) {{ $serialList -join " / " }} else {{ "N/A" }}
    $storageSize = if ($sizeList.Count -gt 0) {{ $sizeList -join " + " }} else {{ "512 GB" }}

    # Operating System
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $osName = if ($os.Caption) {{
        $name = $os.Caption.Trim()
        $arch = if ($os.OSArchitecture) {{ $os.OSArchitecture.Trim() }} else {{ "" }}
        $build = if ($os.BuildNumber) {{ "Build $($os.BuildNumber.Trim())" }} else {{ "" }}
        $extraParts = @($arch, $build) | Where-Object {{ $_ -and $_.Length -gt 0 }}
        $extra = $extraParts -join ", "
        if ($extra) {{ "$name ($extra)" }} else {{ "$name" }}
    }} else {{ "Microsoft Windows" }}

    # Network IP & MAC
    $ip = "127.0.0.1"
    $mac = ""
    $net = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled = True" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($net) {{
        if ($net.IPAddress -and $net.IPAddress[0]) {{ $ip = $net.IPAddress[0] }}
        if ($net.MACAddress) {{ $mac = $net.MACAddress }}
    }}

    $notes = "Auto-enrolled on $hostname | Motherboard: $mb | Storage: $storage | User: $Assigned"

    Write-Host "`n================ DETECTED DEVICE SPECS ================" -ForegroundColor Yellow
    Write-Host "  Device Name    : $hostname"
    Write-Host "  User Name      : $Assigned"
    Write-Host "  Serial Number  : $serial"
    Write-Host "  Manufacturer   : $mfg"
    Write-Host "  Model          : $model"
    Write-Host "  Category       : $assetType"
    Write-Host "  Motherboard    : $mb"
    Write-Host "  Processor      : $cpu"
    Write-Host "  Memory (RAM)   : $ram (Vendor: $ramVendor, Serial: $ramSerial)"
    Write-Host "  Storage        : $storage (Vendor: $storageVendor, Serial: $storageSerial)"
    Write-Host "  OS             : $osName"
    Write-Host "  IP Address     : $ip"
    Write-Host "=======================================================`n" -ForegroundColor Yellow

    $bodyObj = @{{
        barcode = $serial
        serial_number = $serial
        barcode_format = "CODE128"
        asset_type = $assetType
        manufacturer = $mfg
        model = $model
        product_code = ""
        cpu = $cpu
        cpu_model = $cpu
        ram = $ram
        ram_vendor = $ramVendor
        ram_size = "$normGb GB"
        ram_serial = $ramSerial
        storage = $storage
        storage_vendor = $storageVendor
        storage_model = $storageModel
        storage_serial = $storageSerial
        storage_size = $storageSize
        motherboard = $mb
        motherboard_mfg = $boardMfg
        motherboard_product = $boardProd
        motherboard_serial = $boardSerial
        device_name = $hostname
        hostname = $hostname
        assigned_to = $Assigned
        os_name = $osName
        ip_address = $ip
        mac_address = $mac
        status = if ($Assigned) {{ "Assigned" }} else {{ "Available" }}
        department = $Department
        location = $Location
        notes = $notes
    }}

    $jsonBody = $bodyObj | ConvertTo-Json
    $headers = @{{
        "Content-Type" = "application/json"
        "User-Agent" = "ITAssetManagerPowerShellAgent/2.2"
    }}
    if ($Key) {{
        $headers["X-Asset-Key"] = $Key
    }}

    $targetUrl = "$Server/api/autodiscover"
    Write-Host "Uploading specifications to $targetUrl..." -ForegroundColor Cyan

    $resp = Invoke-RestMethod -Uri $targetUrl -Method Post -Body $jsonBody -Headers $headers -TimeoutSec 15
    $action = if ($resp.action) {{ $resp.action }} else {{ "registered" }}
    $assetId = if ($resp.id) {{ $resp.id }} else {{ "" }}
    if ($resp.already_enrolled) {{
        Write-Host "`n[ALERT] Device #$assetId ($mfg $model) is ALREADY ENROLLED!" -ForegroundColor Yellow
        if ($resp.config_changed -and $resp.changes) {{
            Write-Host "[ALERT] Only hardware/system configuration was updated (identity, status, and assignment unchanged):" -ForegroundColor Yellow
            foreach ($chg in $resp.changes) {{
                $lbl = if ($chg.label) {{ $chg.label }} else {{ $chg.field }}
                $oldV = if ($chg.old) {{ $chg.old }} else {{ "(empty)" }}
                $newV = if ($chg.new) {{ $chg.new }} else {{ "(empty)" }}
                Write-Host "  - $lbl : $oldV -> $newV" -ForegroundColor Cyan
            }}
        }} else {{
            Write-Host "[ALERT] No configuration changes detected. Existing asset record was not modified." -ForegroundColor Yellow
        }}
    }} else {{
        Write-Host "Success! Asset #$assetId ($mfg $model) has been $action in the database." -ForegroundColor Green
    }}

    if ($InstallTask) {{
        $taskScript = "$env:ProgramData\\ITAssetManagerAgent.ps1"
        Invoke-RestMethod -Uri "$Server/agent.ps1" -OutFile $taskScript -TimeoutSec 15
        $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$taskScript`" -Server `"$Server`" -Key `"$Key`""
        $trig = New-ScheduledTaskTrigger -Daily -At 10:15AM
        Register-ScheduledTask -TaskName "ITAssetManagerSync" -Action $act -Trigger $trig -Force | Out-Null
        Write-Host "✅ Daily Windows Scheduled Task 'ITAssetManagerSync' installed." -ForegroundColor Green
    }}
}} catch {{
    Write-Host "❌ Failed to discover or register asset: $_" -ForegroundColor Red
    exit 1
}}
"""
    return script, 200, {'Content-Type': 'text/plain'}

@app.get('/api/verify-key')
@require_admin
def verify_key():
    return jsonify(ok=True, message='API key is valid')

@app.get('/api/detect/local')
@require_admin
def detect_local():
    """
    Auto-detects the hardware specs of the local Ubuntu machine.
    """
    specs = hd.get_host_specs()
    return jsonify(ok=True, specs=specs)

def _find_asset_by_lookup_payload(db, raw_barcode: str):
    """Resolves an asset row from an /asset/<id> URL, parsed serial/service tag, barcode, or raw payload."""
    raw = (raw_barcode or '').strip()
    if not raw:
        return None, ''
    parsed_sn = ai.extract_serial_from_payload(raw)
    barcode = parsed_sn or raw
    m_asset_url = re.search(r'/asset/(\d+)(?:[/?#]|$)', raw)
    lookup_asset_id = int(m_asset_url.group(1)) if m_asset_url else None
    row = None
    if lookup_asset_id:
        row = db.execute('SELECT * FROM assets WHERE id=? LIMIT 1', (lookup_asset_id,)).fetchone()
    if not row:
        row = db.execute(
            '''SELECT * FROM assets
               WHERE barcode=? OR (serial_number != "" AND serial_number=?)
                  OR barcode=? OR (serial_number != "" AND serial_number=?)
               LIMIT 1''',
            (barcode, barcode, raw, raw)
        ).fetchone()
    return row, barcode


def _decode_barcodes_from_image(img, scan_mode: str = 'auto', high_accuracy: bool = True):
    """Multi-pass C++ zxingcpp barcode/QR decoder (fast grayscale -> autocontrast -> center-ROI 2x upscale)."""
    barcodes = []
    barcode_formats = []
    try:
        bf = zxingcpp.BarcodeFormat
        if scan_mode == 'qr':
            fmt_mask = bf.QRCode | bf.MicroQRCode | bf.RMQRCode | bf.DataMatrix | bf.Aztec
        elif scan_mode == 'barcode':
            fmt_mask = bf.AllLinear | bf.PDF417 | bf.CompactPDF417
        else:
            fmt_mask = bf.AllReadable

        def _run_read(arr, binarizer=zxingcpp.Binarizer.LocalAverage):
            return zxingcpp.read_barcodes(
                arr,
                formats=fmt_mask,
                try_rotate=True,
                try_downscale=True,
                try_invert=True,
                binarizer=binarizer,
            )

        gray = img if img.mode == 'L' else img.convert('L')
        gray_arr = np.asarray(gray)
        results = _run_read(gray_arr, zxingcpp.Binarizer.LocalAverage)

        if not results and high_accuracy:
            boosted = ImageOps.autocontrast(gray, cutoff=2)
            results = _run_read(np.asarray(boosted), zxingcpp.Binarizer.GlobalHistogram)

        if not results and high_accuracy and min(gray.size) >= 300:
            # Recover small/distant QR or tiny 1D Service Tag barcodes inside the central aim region
            w, h = gray.size
            cw, ch = int(w * 0.65), int(h * 0.65)
            x0, y0 = (w - cw) // 2, (h - ch) // 2
            roi = ImageOps.autocontrast(gray.crop((x0, y0, x0 + cw, y0 + ch)), cutoff=1)
            if max(roi.size) <= 1000:
                roi = roi.resize((roi.width * 2, roi.height * 2), Image.Resampling.BICUBIC)
            results = _run_read(np.asarray(roi), zxingcpp.Binarizer.LocalAverage)

        for b in results:
            txt = (b.text or '').strip()
            if txt and txt not in barcodes:
                barcodes.append(txt)
                barcode_formats.append(getattr(b.format, 'name', str(b.format)))
    except Exception:
        pass
    return barcodes, barcode_formats


def _open_uploaded_image(raw_bytes: bytes):
    """Opens, applies EXIF orientation if present, and forces full decode once."""
    img = Image.open(io.BytesIO(raw_bytes))
    img = ImageOps.exif_transpose(img)
    img.load()
    return img


@app.get('/api/lookup')
@require_admin
def lookup():
    raw_barcode = clean(request.args.get('barcode'), 512)
    fmt = clean(request.args.get('format', ''))
    model_hint = clean(request.args.get('model', ''))
    if not raw_barcode:
        return jsonify(error='barcode required'), 400

    with connect() as db:
        row, barcode = _find_asset_by_lookup_payload(db, raw_barcode)
        asset_dict = serialize_asset(row) if row else None
        if asset_dict:
            attach_employee_details(db, [asset_dict])

        # Check if another asset has this model to borrow specs
        learned = None
        if not row and model_hint:
            learned_row = db.execute('SELECT manufacturer, model, cpu, ram, storage, asset_type FROM assets WHERE model LIKE ? AND cpu != "" LIMIT 1', (f"%{model_hint}%",)).fetchone()
            if learned_row:
                learned = dict(learned_row)

    suggested = hd.enrich_barcode_details(barcode, fmt, model_hint)

    # Enhance with Multi-Brand AI Engine (covers Apple, Asus, Acer, Surface, HP, Lenovo, Cisco, etc.)
    ai_info = ai.ai_infer_device(f"{barcode} {model_hint}", barcode)
    if not suggested.get('manufacturer') and ai_info.get('manufacturer'):
        suggested['manufacturer'] = ai_info['manufacturer']
    if not suggested.get('model') and ai_info.get('model'):
        suggested['model'] = ai_info['model']
    if not suggested.get('cpu') and ai_info.get('cpu'):
        suggested['cpu'] = ai_info['cpu']
    if not suggested.get('ram') and ai_info.get('ram'):
        suggested['ram'] = ai_info['ram']
    if not suggested.get('storage') and ai_info.get('storage'):
        suggested['storage'] = ai_info['storage']
    if not suggested.get('product_code') and ai_info.get('product_code'):
        suggested['product_code'] = ai_info['product_code']
    if ai_info.get('asset_type') and ai_info['asset_type'] != 'Laptop':
        suggested['asset_type'] = ai_info['asset_type']

    if learned and not suggested.get('cpu'):
        suggested['cpu'] = learned.get('cpu', '')
        suggested['ram'] = learned.get('ram', '')
        suggested['storage'] = learned.get('storage', '')
        suggested['source'] += " + Learned from past inventory record"

    return jsonify(
        found=bool(asset_dict),
        asset=asset_dict,
        suggested=suggested
    )

def build_assets_query(q='', status_filter='', type_filter='', os_filter='', os_version=''):
    query = 'SELECT * FROM assets WHERE 1=1'
    params = []

    if q:
        like = '%' + q + '%'
        query += ''' AND (barcode LIKE ? OR serial_number LIKE ? OR manufacturer LIKE ? OR model LIKE ? OR assigned_to LIKE ? OR location LIKE ? OR department LIKE ? OR cpu LIKE ? OR os_name LIKE ? OR hostname LIKE ? OR device_name LIKE ? OR storage_vendor LIKE ? OR storage_model LIKE ? OR notes LIKE ? OR deprecation_reason LIKE ? OR vendor_name LIKE ? OR vendor_details LIKE ? OR invoice_number LIKE ?)'''
        params.extend([like] * 18)

    if status_filter and status_filter.lower() != 'all':
        if status_filter.lower() in ('retired', 'deprecated'):
            query += " AND (status='Retired' OR status='Deprecated')"
        else:
            query += ' AND status=?'
            params.append(status_filter)

    if type_filter and type_filter.lower() != 'all':
        query += ' AND asset_type=?'
        params.append(type_filter)

    if os_filter and os_filter.lower() != 'all':
        os_lower = os_filter.strip().lower()
        if os_lower in ('ubuntu', 'linux'):
            query += " AND (LOWER(os_name) LIKE ? OR LOWER(os_name) LIKE ? OR LOWER(os_name) LIKE ?)"
            params.extend(['%ubuntu%', '%linux%', '%debian%'])
        elif os_lower == 'windows':
            query += " AND LOWER(os_name) LIKE ?"
            params.append('%windows%')
        elif os_lower in ('mac', 'macos', 'darwin', 'apple'):
            query += " AND (LOWER(os_name) LIKE ? OR LOWER(os_name) LIKE ? OR LOWER(os_name) LIKE ?)"
            params.extend(['%mac%', '%darwin%', '%apple%'])
        else:
            query += " AND LOWER(os_name) LIKE ?"
            params.append(f"%{os_lower}%")

    if os_version and os_version.lower() != 'all':
        query += " AND LOWER(TRIM(os_name)) = LOWER(?)"
        params.append(os_version.strip())

    return query, params

@app.post('/api/ai/infer')
@require_admin
def ai_infer():
    """
    AI Multi-Brand Spec Extractor (Zero API Key required).
    Parses any model, serial, sticker OCR text, or specs across all brands.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400
    text = clean(data.get('text', ''), 2000)
    barcode = clean(data.get('barcode', ''), 255)
    if not text and not barcode:
        return jsonify(error='Text or Barcode required for AI inference'), 400

    inferred = ai.ai_infer_device(text or barcode, barcode)
    return jsonify(ok=True, inferred=inferred)

@app.post('/api/scan/frame')
@require_admin
def scan_live_camera_frame():
    """Ultra-fast C++ zxingcpp barcode/QR decoder for live camera frames (~10-20ms, zero OCR)."""
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify(ok=False, error='No frame provided'), 400
    scan_mode = clean(request.form.get('scan_mode', 'auto'), 20).lower()
    if scan_mode not in ('auto', 'qr', 'barcode'):
        scan_mode = 'auto'
    try:
        raw_bytes = f.read()
        if not raw_bytes:
            return jsonify(ok=True, found=False)
        img = _open_uploaded_image(raw_bytes)
        if max(img.size) > 1080:
            img.thumbnail((1080, 1080), Image.Resampling.BILINEAR)
    except Exception:
        return jsonify(ok=True, found=False)

    barcodes, barcode_formats = _decode_barcodes_from_image(img, scan_mode=scan_mode)
    if not barcodes:
        return jsonify(ok=True, found=False)

    raw_payload = barcodes[0]
    fmt_name = barcode_formats[0] if barcode_formats else 'QR_CODE'
    matched_asset = None
    clean_serial = raw_payload
    try:
        with connect() as db:
            row, clean_serial = _find_asset_by_lookup_payload(db, raw_payload)
            if row:
                matched_asset = serialize_asset(row)
                attach_employee_details(db, [matched_asset])
    except Exception:
        clean_serial = ai.extract_serial_from_payload(raw_payload) or raw_payload

    return jsonify(
        ok=True,
        found=True,
        raw_payload=raw_payload,
        clean_serial=clean_serial,
        barcode_format=fmt_name,
        matched_asset=matched_asset,
    )


@app.post('/api/scan/image')
@require_admin
def scan_image():
    """
    Scans an uploaded image or camera snapshot according to the user's selected scan_mode:
    - 'auto': QR / 2D codes + 1D Barcodes first; runs RapidOCR only if no barcode/QR is found
    - 'qr': QR Code / DataMatrix / Aztec only (extracts embedded serial from URL/JSON/text)
    - 'barcode': 1D / stacked barcodes only (Code128, Code39, EAN, UPC, PDF417)
    - 'ocr': RapidOCR sticker/backplate text reading only (with rotation fallback)
    """
    img = None
    scan_mode = 'auto'
    if 'file' in request.files:
        scan_mode = clean(request.form.get('scan_mode', 'auto'), 20).lower()
        f = request.files['file']
        if not f or f.filename == '':
            return jsonify(error='No file selected'), 400
        try:
            raw_bytes = f.read()
            if not raw_bytes:
                return jsonify(error='Empty image file provided'), 400
            img = _open_uploaded_image(raw_bytes)
        except Exception as e:
            return jsonify(error=f'Invalid image file: {e!s}'), 400
    elif request.is_json and isinstance(request.json, dict) and 'image_base64' in request.json:
        scan_mode = clean(request.json.get('scan_mode', 'auto'), 20).lower()
        b64_data = request.json['image_base64']
        if ',' in b64_data:
            b64_data = b64_data.split(',', 1)[1]
        try:
            raw_bytes = base64.b64decode(b64_data)
            if not raw_bytes:
                return jsonify(error='Empty base64 image data'), 400
            img = _open_uploaded_image(raw_bytes)
        except Exception as e:
            return jsonify(error=f'Invalid base64 image: {e!s}'), 400
    else:
        return jsonify(error='Provide an image file in form-data or image_base64 in JSON'), 400

    if scan_mode not in ('auto', 'qr', 'barcode', 'ocr'):
        scan_mode = 'auto'

    # Cap ultra-high-res 12-48MP phone images cleanly for fast C++ barcode decode
    if max(img.size) > 1600:
        img.thumbnail((1600, 1600), Image.Resampling.BILINEAR)

    # 1. Barcode & QR scanning via zxingcpp (unless strictly Text OCR mode)
    barcodes, barcode_formats = ([], [])
    if scan_mode != 'ocr':
        barcodes, barcode_formats = _decode_barcodes_from_image(img, scan_mode=scan_mode)

    raw_payload = barcodes[0] if barcodes else ''
    parsed_serial_hint = ai.extract_serial_from_payload(raw_payload) if raw_payload else ''
    primary_barcode = parsed_serial_hint or raw_payload

    # Fast-path DB check before OCR/external AI: registered devices resolve in ~2ms!
    matched_asset = None
    if raw_payload or primary_barcode:
        try:
            with connect() as db:
                m_row, _ = _find_asset_by_lookup_payload(db, raw_payload or primary_barcode)
                if m_row:
                    matched_asset = serialize_asset(m_row)
                    attach_employee_details(db, [matched_asset])
        except Exception:
            pass

    if matched_asset:
        has_qr = any('qr' in f.lower() or 'matrix' in f.lower() or 'aztec' in f.lower() for f in barcode_formats)
        has_1d = any(('qr' not in f.lower() and 'matrix' not in f.lower() and 'aztec' not in f.lower()) for f in barcode_formats)
        methods = [m_lbl for cond, m_lbl in ((has_qr, 'QR Code'), (has_1d, 'Barcode')) if cond]
        inferred = {
            **matched_asset,
            'ai_confidence': 1.0,
            'source': 'Inventory Database Match',
        }
        return jsonify(
            ok=True,
            scan_mode=scan_mode,
            detected_method=' + '.join(methods) if methods else scan_mode.upper(),
            raw_payload=raw_payload,
            barcodes_found=barcodes,
            barcode_formats=barcode_formats,
            ocr_lines_found=[],
            device=inferred,
            matched_asset=matched_asset,
        )

    # 2. RapidOCR text reading (skip in 'auto' mode if barcode/QR already matched — avoids ~2s delay!)
    ocr_lines = []
    if scan_mode == 'ocr' or (scan_mode == 'auto' and not barcodes):
        try:
            ocr = get_ocr_engine()
            img_ocr = img.convert('RGB')
            if max(img_ocr.size) > 1100:
                img_ocr.thumbnail((1100, 1100), Image.Resampling.BILINEAR)
            ocr_res, _ = ocr(np.array(img_ocr))
            if ocr_res:
                ocr_lines = [item[1].strip() for item in ocr_res if item[1].strip()]
            # If sticker text was sideways/upside-down and produced nothing, try quick 90/270/180 rotations
            if not ocr_lines:
                for deg in (90, 270, 180):
                    rot_res, _ = ocr(np.array(img_ocr.rotate(deg, expand=True)))
                    if rot_res:
                        ocr_lines = [item[1].strip() for item in rot_res if item[1].strip()]
                        if ocr_lines:
                            break
        except Exception as e:
            logger.warning(f"RapidOCR error: {e}")

    combined_parts = []
    if raw_payload:
        combined_parts.append(raw_payload)
    if primary_barcode and primary_barcode != raw_payload:
        combined_parts.append(primary_barcode)
    combined_parts.extend(ocr_lines)
    combined_text = "\n".join(combined_parts)

    # 3. AI Hardware Inference + DB match fallback (e.g. serial extracted from OCR)
    inferred = ai.ai_infer_device(combined_text, barcode_hint=primary_barcode)
    if not inferred.get("serial_number") and primary_barcode:
        inferred["serial_number"] = primary_barcode
    if not inferred.get("barcode") and inferred.get("serial_number"):
        inferred["barcode"] = inferred["serial_number"]

    lookup_cand = inferred.get("serial_number") or inferred.get("barcode") or ''
    if lookup_cand and lookup_cand != primary_barcode:
        try:
            with connect() as db:
                m_row, _ = _find_asset_by_lookup_payload(db, lookup_cand)
                if m_row:
                    matched_asset = serialize_asset(m_row)
                    attach_employee_details(db, [matched_asset])
        except Exception:
            pass

    has_qr = any('qr' in f.lower() or 'matrix' in f.lower() or 'aztec' in f.lower() for f in barcode_formats)
    has_1d = any(('qr' not in f.lower() and 'matrix' not in f.lower() and 'aztec' not in f.lower()) for f in barcode_formats)
    methods = []
    if has_qr:
        methods.append('QR Code')
    if has_1d:
        methods.append('Barcode')
    if ocr_lines:
        methods.append('Text OCR')
    detected_method = ' + '.join(methods) if methods else scan_mode.upper()

    return jsonify(
        ok=True,
        scan_mode=scan_mode,
        detected_method=detected_method,
        raw_payload=raw_payload,
        barcodes_found=barcodes,
        barcode_formats=barcode_formats,
        ocr_lines_found=ocr_lines,
        device=inferred,
        matched_asset=matched_asset,
    )

@app.post('/api/bills/analyze')
@require_admin
def analyze_bill():
    """
    Uploads a device purchase bill/invoice (image or PDF), extracts purchase date,
    vendor details, price, warranty, invoice number, and device info via Gemini AI
    (with RapidOCR / offline text fallback), calculates current depreciated value,
    and stages the bill file for attachment to the asset.
    """
    raw_bytes = None
    orig_name = ''
    mime_type = ''

    if 'file' in request.files:
        f = request.files['file']
        if not f or not f.filename:
            return jsonify(error='No bill file selected'), 400
        orig_name = f.filename
        mime_type = f.mimetype or ''
        raw_bytes = f.read()
    elif request.is_json and isinstance(request.json, dict) and request.json.get('file_base64'):
        b64_data = str(request.json.get('file_base64') or '')
        if ',' in b64_data:
            header, b64_data = b64_data.split(',', 1)
            m_mime = re.match(r'^data:([^;]+);base64', header, re.IGNORECASE)
            if m_mime:
                mime_type = m_mime.group(1)
        orig_name = str(request.json.get('filename') or 'bill.jpg')
        mime_type = mime_type or str(request.json.get('mime_type') or '')
        try:
            raw_bytes = base64.b64decode(b64_data)
        except Exception as e:
            return jsonify(error=f'Invalid base64 bill data: {e!s}'), 400
    else:
        return jsonify(error='Provide a bill file (JPG, PNG, WEBP, or PDF)'), 400

    try:
        stored_name, clean_orig_name, resolved_mime = save_bill_bytes(raw_bytes, orig_name, mime_type)
    except ValueError as e:
        return jsonify(error=str(e)), 400

    ocr_engine_instance = None
    try:
        ocr_engine_instance = get_ocr_engine()
    except Exception:
        pass

    result = ai.extract_bill_details(
        raw_bytes,
        filename=clean_orig_name,
        mime_type=resolved_mime,
        ocr_engine=ocr_engine_instance,
    )
    ext = dict(result.get('extracted') or {})
    ext['scanned_at'] = datetime.now(UTC).isoformat()

    return jsonify(
        ok=True,
        ai_source=result.get('ai_source', 'AI Bill Parser'),
        extracted=ext,
        depreciation=result.get('depreciation', {}),
        warranty=result.get('warranty', {}),
        bill={
            'bill_filename': stored_name,
            'bill_original_name': clean_orig_name,
            'bill_mime_type': resolved_mime,
            'preview_url': f'/api/bills/preview/{stored_name}',
        },
    )

@app.get('/api/bills/preview/<path:filename>')
@require_admin
def preview_staged_bill(filename):
    """Serves a staged or stored bill file safely from BILLS_DIR."""
    safe_name = sanitize_bill_filename(filename)
    if not safe_name:
        return jsonify(error='Invalid bill filename'), 404
    file_path = os.path.join(BILLS_DIR, safe_name)
    if not os.path.isfile(file_path):
        return jsonify(error='Bill file not found'), 404
    ext = os.path.splitext(safe_name)[1].lower()
    mime = BILL_MIME_BY_EXT.get(ext, 'application/octet-stream')
    as_att = request.args.get('download') in ('1', 'true', 'yes')
    resp = send_file(file_path, mimetype=mime, as_attachment=as_att, download_name=safe_name)
    resp.headers['Content-Security-Policy'] = "sandbox allow-same-origin; default-src 'none'; img-src 'self'; object-src 'self';"
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp

@app.get('/api/assets/<int:asset_id>/bill')
@protected
def get_asset_bill(asset_id):
    """Serves or downloads the purchase bill attached to an asset."""
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute(
            'SELECT id, assigned_to, assigned_employee_id, bill_filename, bill_original_name, bill_mime_type FROM assets WHERE id=?',
            (asset_id,)
        ).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden: You can only view bills for your own assigned assets', ok=False), 403
    if not row.get('bill_filename'):
        return jsonify(error='No bill attached to this asset'), 404
    safe_name = sanitize_bill_filename(row['bill_filename'])
    file_path = os.path.join(BILLS_DIR, safe_name) if safe_name else ''
    if not file_path or not os.path.isfile(file_path):
        return jsonify(error='Attached bill file not found on disk'), 404
    mime = row.get('bill_mime_type') or BILL_MIME_BY_EXT.get(os.path.splitext(safe_name)[1].lower(), 'application/octet-stream')
    dl_name = re.sub(r'[\r\n"\\/]+', '_', row.get('bill_original_name') or safe_name)[:180]
    as_att = request.args.get('download') in ('1', 'true', 'yes')
    resp = send_file(file_path, mimetype=mime, as_attachment=as_att, download_name=dl_name)
    resp.headers['Content-Security-Policy'] = "sandbox allow-same-origin; default-src 'none'; img-src 'self'; object-src 'self';"
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp

@app.post('/api/assets/<int:asset_id>/bill')
@require_admin
def upload_asset_bill(asset_id):
    """Uploads/replaces the purchase bill directly on an existing asset, scans all invoice details, and persists them."""
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    if 'file' not in request.files:
        return jsonify(error='No bill file provided'), 400
    f = request.files['file']
    if not f or not f.filename:
        return jsonify(error='No bill file selected'), 400
    raw_bytes = f.read()
    try:
        stored_name, clean_orig_name, resolved_mime = save_bill_bytes(raw_bytes, f.filename, f.mimetype or '')
    except ValueError as e:
        return jsonify(error=str(e)), 400

    ocr_engine_instance = None
    try:
        ocr_engine_instance = get_ocr_engine()
    except Exception:
        pass
    scan_res = ai.extract_bill_details(raw_bytes, filename=clean_orig_name, mime_type=resolved_mime, ocr_engine=ocr_engine_instance)
    ext = dict(scan_res.get('extracted') or {})
    ext['scanned_at'] = datetime.now(UTC).isoformat()
    bill_details_str = json.dumps(ext)[:32000]

    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            path = os.path.join(BILLS_DIR, stored_name)
            if os.path.exists(path):
                os.remove(path)
            return jsonify(error='Asset not found'), 404
        old_bill = old.get('bill_filename') or ''
        now = datetime.now(UTC).isoformat()
        merged = dict(old)
        merged['bill_filename'] = stored_name
        merged['bill_original_name'] = clean_orig_name
        merged['bill_mime_type'] = resolved_mime
        merged['bill_details_json'] = bill_details_str
        for k in ('invoice_number', 'purchase_date', 'vendor_name', 'vendor_details', 'currency', 'warranty_expiry'):
            if not str(merged.get(k) or '').strip() and ext.get(k):
                merged[k] = ext[k]
        if merged.get('purchase_price') is None and ext.get('purchase_price') is not None:
            merged['purchase_price'] = ext['purchase_price']
        if merged.get('warranty_months') is None and ext.get('warranty_months') is not None:
            merged['warranty_months'] = ext['warranty_months']
        enrich_financial_values(merged)

        db.execute(
            '''UPDATE assets SET
               bill_filename=?, bill_original_name=?, bill_mime_type=?, bill_details_json=?,
               invoice_number=?, purchase_date=?, vendor_name=?, vendor_details=?,
               purchase_price=?, currency=?, warranty_months=?, warranty_expiry=?,
               useful_life_years=?, salvage_value=?, depreciation_method=?, depreciated_value=?,
               updated_at=? WHERE id=?''',
            (
                stored_name, clean_orig_name, resolved_mime, bill_details_str,
                merged.get('invoice_number') or '', merged.get('purchase_date') or '',
                merged.get('vendor_name') or '', merged.get('vendor_details') or '',
                merged.get('purchase_price'), merged.get('currency') or 'INR',
                merged.get('warranty_months'), merged.get('warranty_expiry') or '',
                merged.get('useful_life_years'), merged.get('salvage_value'),
                merged.get('depreciation_method') or 'Straight-Line', merged.get('depreciated_value'),
                now, asset_id,
            )
        )
        if old_bill and old_bill != stored_name:
            remove_unreferenced_bill_file(db, old_bill, exclude_asset_id=asset_id)
        log_asset_event(
            db, asset_id, 'MODIFIED',
            f"Purchase bill attached & scanned: {clean_orig_name}",
            {'bill_original_name': clean_orig_name, 'ai_source': ext.get('ai_source', '')},
            asset_info=old
        )

    return jsonify(
        ok=True,
        extracted=ext,
        bill={
            'bill_filename': stored_name,
            'bill_original_name': clean_orig_name,
            'bill_mime_type': resolved_mime,
            'bill_url': f'/api/assets/{asset_id}/bill',
            'bill_details': ext,
        }
    )

@app.post('/api/assets/<int:asset_id>/bill/rescan')
@require_admin
def rescan_asset_bill(asset_id):
    """Scans or rescans the attached purchase bill of an existing asset and persists all extracted details."""
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404
        safe_name = sanitize_bill_filename(old.get('bill_filename') or '')
        if not safe_name:
            return jsonify(error='No bill attached to this asset'), 404
        file_path = os.path.join(BILLS_DIR, safe_name)
        if not os.path.isfile(file_path):
            return jsonify(error='Attached bill file not found on disk'), 404
        with open(file_path, 'rb') as bf:
            raw_bytes = bf.read()

        ocr_engine_instance = None
        try:
            ocr_engine_instance = get_ocr_engine()
        except Exception:
            pass
        scan_res = ai.extract_bill_details(
            raw_bytes,
            filename=old.get('bill_original_name') or safe_name,
            mime_type=old.get('bill_mime_type') or '',
            ocr_engine=ocr_engine_instance,
        )
        ext = dict(scan_res.get('extracted') or {})
        ext['scanned_at'] = datetime.now(UTC).isoformat()
        bill_details_str = json.dumps(ext)[:32000]
        now = datetime.now(UTC).isoformat()

        merged = dict(old)
        merged['bill_details_json'] = bill_details_str
        for k in ('invoice_number', 'purchase_date', 'vendor_name', 'vendor_details', 'currency', 'warranty_expiry'):
            if not str(merged.get(k) or '').strip() and ext.get(k):
                merged[k] = ext[k]
        if merged.get('purchase_price') is None and ext.get('purchase_price') is not None:
            merged['purchase_price'] = ext['purchase_price']
        if merged.get('warranty_months') is None and ext.get('warranty_months') is not None:
            merged['warranty_months'] = ext['warranty_months']
        enrich_financial_values(merged)

        db.execute(
            '''UPDATE assets SET
               bill_details_json=?, invoice_number=?, purchase_date=?, vendor_name=?, vendor_details=?,
               purchase_price=?, currency=?, warranty_months=?, warranty_expiry=?,
               useful_life_years=?, salvage_value=?, depreciation_method=?, depreciated_value=?,
               updated_at=? WHERE id=?''',
            (
                bill_details_str,
                merged.get('invoice_number') or '', merged.get('purchase_date') or '',
                merged.get('vendor_name') or '', merged.get('vendor_details') or '',
                merged.get('purchase_price'), merged.get('currency') or 'INR',
                merged.get('warranty_months'), merged.get('warranty_expiry') or '',
                merged.get('useful_life_years'), merged.get('salvage_value'),
                merged.get('depreciation_method') or 'Straight-Line', merged.get('depreciated_value'),
                now, asset_id,
            )
        )
        updated_row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        asset_dict = serialize_asset(updated_row)
        if asset_dict:
            attach_employee_details(db, [asset_dict])

    return jsonify(ok=True, asset=asset_dict, bill_details=ext, ai_source=ext.get('ai_source', ''))

@app.delete('/api/assets/<int:asset_id>/bill')
@require_super_admin
def delete_asset_bill(asset_id):
    """Detaches and deletes the purchase bill from an asset."""
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404
        old_bill = old.get('bill_filename') or ''
        now = datetime.now(UTC).isoformat()
        db.execute(
            'UPDATE assets SET bill_filename=?, bill_original_name=?, bill_mime_type=?, bill_details_json=?, updated_at=? WHERE id=?',
            ('', '', '', '', now, asset_id)
        )
        if old_bill:
            remove_unreferenced_bill_file(db, old_bill, exclude_asset_id=asset_id)
            log_asset_event(
                db, asset_id, 'MODIFIED',
                f"Purchase bill removed: {old.get('bill_original_name') or old_bill}",
                {'removed_bill': old.get('bill_original_name') or old_bill},
                asset_info=old
            )
    return jsonify(ok=True, message='Bill attachment removed')

@app.get('/api/stats')
@protected
def stats():
    ctx = get_current_user_context()
    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        cnt_row = db.execute(
            f'''SELECT COUNT(*) AS total,
                       COALESCE(SUM(status = 'Available'), 0) AS available,
                       COALESCE(SUM(status = 'Assigned'), 0) AS assigned,
                       COALESCE(SUM(status IN ('In Repair', 'Repair')), 0) AS repair,
                       COALESCE(SUM(status IN ('Retired', 'Deprecated')), 0) AS retired
                FROM assets WHERE 1=1{scope_sql}''',
            scope_params
        ).fetchone()
        total = int(cnt_row['total'] or 0)
        available = int(cnt_row['available'] or 0)
        assigned = int(cnt_row['assigned'] or 0)
        repair = int(cnt_row['repair'] or 0)
        retired = int(cnt_row['retired'] or 0)

        # Asset type counts across all categories
        type_rows = db.execute(f'SELECT asset_type, COUNT(*) as c FROM assets WHERE 1=1{scope_sql} GROUP BY asset_type ORDER BY c DESC', scope_params).fetchall()
        by_type = {r['asset_type'] or 'Uncategorized': r['c'] for r in type_rows}

        # Top manufacturers
        mfg_rows = db.execute(f'SELECT manufacturer, COUNT(*) as c FROM assets WHERE manufacturer != ""{scope_sql} GROUP BY manufacturer ORDER BY c DESC LIMIT 6', scope_params).fetchall()
        by_mfg = {r['manufacturer']: r['c'] for r in mfg_rows}

        # OS breakdown (all distinct OS versions)
        os_rows = db.execute(f'SELECT os_name, COUNT(*) as c FROM assets WHERE os_name != ""{scope_sql} GROUP BY os_name ORDER BY c DESC', scope_params).fetchall()
        by_os = {r['os_name']: r['c'] for r in os_rows}
        os_versions = [r['os_name'] for r in os_rows if r.get('os_name')]

        # Financial, depreciation & warranty summary (only fetch rows with financial or warranty data)
        fin_rows = db.execute(
            f'''SELECT asset_type, purchase_price, purchase_date, currency, useful_life_years,
                      salvage_value, depreciation_method, warranty_months, warranty_expiry
               FROM assets
               WHERE (purchase_price IS NOT NULL OR (warranty_expiry IS NOT NULL AND warranty_expiry != '') OR warranty_months IS NOT NULL){scope_sql}''',
            scope_params
        ).fetchall()

    total_purchase_value = 0.0
    total_current_value = 0.0
    priced_assets = 0
    currency_counts = {}
    warranty_active = 0
    warranty_expiring_soon = 0
    warranty_expired = 0

    for r in fin_rows:
        price = ai.to_float(r.get('purchase_price'), None)
        if price is not None:
            asset_type = (r.get('asset_type') or 'Laptop').lower()
            life = ai.to_float(r.get('useful_life_years'), None) or ai.DEFAULT_USEFUL_LIFE_BY_TYPE.get(asset_type, 3.0)
            salvage = ai.to_float(r.get('salvage_value'), 0.0) or 0.0
            method = r.get('depreciation_method') or 'Straight-Line'
            dep = ai.calculate_depreciation(
                purchase_price=price,
                purchase_date=r.get('purchase_date') or '',
                useful_life_years=life,
                salvage_value=salvage,
                method=method,
            )
            priced_assets += 1
            total_purchase_value += float(dep['purchase_price'] or 0)
            total_current_value += float(dep['depreciated_value'] or 0)
            cur = (r.get('currency') or 'INR').upper()
            currency_counts[cur] = currency_counts.get(cur, 0) + 1
        war = ai.compute_warranty_info(
            purchase_date=r.get('purchase_date') or '',
            warranty_months=r.get('warranty_months'),
            warranty_expiry=r.get('warranty_expiry') or '',
        )
        ws = war.get('warranty_status')
        if ws == 'Active':
            warranty_active += 1
        elif ws == 'Expiring Soon':
            warranty_expiring_soon += 1
        elif ws == 'Expired':
            warranty_expired += 1

    primary_currency = max(currency_counts, key=currency_counts.get) if currency_counts else 'INR'
    total_depreciation = round(max(0.0, total_purchase_value - total_current_value), 2)

    return jsonify(
        total=total,
        available=available,
        assigned=assigned,
        repair=repair,
        retired=retired,
        by_type=by_type,
        by_manufacturer=by_mfg,
        by_os=by_os,
        os_versions=os_versions,
        financial={
            'priced_assets': priced_assets,
            'currency': primary_currency,
            'total_purchase_value': round(total_purchase_value, 2),
            'total_current_value': round(total_current_value, 2),
            'total_depreciation': total_depreciation,
            'warranty_active': warranty_active,
            'warranty_expiring_soon': warranty_expiring_soon,
            'warranty_expired': warranty_expired,
        }
    )

_ASSET_SORT_COLUMNS = {
    'id': 'id',
    'serial_number': 'serial_number',
    'asset_type': 'asset_type',
    'manufacturer': 'manufacturer',
    'purchase_price': 'COALESCE(purchase_price, 0)',
    'warranty_expiry': 'warranty_expiry',
    'assigned_date': 'assigned_date',
    'status': 'status',
    'last_seen_at': 'last_seen_at',
}


@app.get('/api/assets')
@protected
def list_assets():
    q = clean(request.args.get('q'), 100)
    status_filter = clean(request.args.get('status'), 50)
    type_filter = clean(request.args.get('type'), 50)
    os_filter = clean(request.args.get('os'), 50)
    os_version = clean(request.args.get('os_version'), 100)
    sort_by_key = clean(request.args.get('sort_by', 'id'), 40).lower()
    sort_expr = _ASSET_SORT_COLUMNS.get(sort_by_key, 'id')
    requested_sort = str(request.args.get('sort', '')).strip().lower()
    sort_dir = 'ASC' if requested_sort == 'asc' else 'DESC'
    page = ai.to_int(request.args.get('page'), 0) or 0
    per_page = ai.to_int(request.args.get('per_page'), 0) or 0
    if per_page > 500:
        per_page = 500
    ctx = get_current_user_context()

    query, params = build_assets_query(q, status_filter, type_filter, os_filter, os_version)
    order_clause = f'ORDER BY {sort_expr} {sort_dir}, id ASC' if sort_expr != 'id' else f'ORDER BY id {sort_dir}'

    has_filters = bool(
        q
        or (status_filter and status_filter.lower() != 'all')
        or (type_filter and type_filter.lower() != 'all')
        or (os_filter and os_filter.lower() != 'all')
        or (os_version and os_version.lower() != 'all')
    )
    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        count_from_query = query.replace('SELECT * FROM assets', 'SELECT COUNT(*) FROM assets', 1)
        filtered_total = db.execute(f"{count_from_query}{scope_sql}", params + scope_params).fetchone()[0]
        total_count = db.execute(f'SELECT COUNT(*) FROM assets WHERE 1=1{scope_sql}', scope_params).fetchone()[0] if has_filters else filtered_total

        if page > 0 and per_page > 0:
            offset = (page - 1) * per_page
            scoped_query = f"{query}{scope_sql} {order_clause} LIMIT {int(per_page)} OFFSET {int(offset)}"
            total_pages = max(1, (filtered_total + per_page - 1) // per_page)
        else:
            scoped_query = f"{query}{scope_sql} {order_clause} LIMIT 1000"
            page = 1
            per_page = filtered_total
            total_pages = 1

        rows = db.execute(scoped_query, params + scope_params).fetchall()
        serialized = [serialize_asset(r) for r in rows]
        attach_employee_details(db, serialized)

    return jsonify(
        assets=serialized,
        total=total_count,
        filtered_total=filtered_total,
        count=len(serialized),
        page=page,
        per_page=per_page,
        total_pages=total_pages,
    )

@app.get('/api/assets/<int:asset_id>')
@protected
def get_asset(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden: You can only view assets assigned to you', ok=False), 403
        asset_dict = serialize_asset(row)
        attach_employee_details(db, [asset_dict])
        return jsonify(asset=asset_dict)

@app.post('/api/assets')
@require_admin
def create_asset():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    raw_status = clean(data.get('status', ''))
    if raw_status and raw_status not in VALID_STATUSES:
        return jsonify(error=f"Invalid status '{raw_status}'. Allowed: {', '.join(VALID_STATUSES)}"), 400

    values = prepare_asset_values(data, default_status='Available')
    if not values['serial_number']:
        return jsonify(error='Serial Number / Service Tag is required'), 400

    now = datetime.now(UTC).isoformat()
    if values['status'] in ('Deprecated', 'Retired') and not values.get('deprecated_at'):
        values['deprecated_at'] = now

    try:
        with connect() as db:
            resolve_employee_link(db, values)
            cols = ','.join(FIELDS) + ',created_at,updated_at'
            placeholders = ','.join(['?'] * (len(FIELDS) + 2))
            cur = db.execute(
                f'INSERT INTO assets ({cols}) VALUES ({placeholders})',
                [values[f] for f in FIELDS] + [now, now]
            )
            new_id = cur.lastrowid

            # 1. Audit record: Device registration
            dev_title = f"{values.get('manufacturer', '')} {values.get('model', '')}".strip() or values.get('serial_number')
            reg_details = {
                'category': values.get('asset_type'),
                'status': values.get('status'),
                'assigned_to': values.get('assigned_to'),
                'department': values.get('department'),
                'specs': {k: values[k] for k in ('cpu', 'ram', 'storage', 'os_name') if values.get(k)}
            }
            if values.get('purchase_price') is not None:
                reg_details['purchase'] = {
                    'price': values['purchase_price'],
                    'currency': values.get('currency') or 'INR',
                    'purchase_date': values.get('purchase_date', ''),
                    'vendor': values.get('vendor_name', ''),
                    'warranty_expiry': values.get('warranty_expiry', ''),
                }
            log_asset_event(
                db, new_id, 'REGISTERED',
                f"Device registered into catalog: {dev_title}",
                reg_details,
                asset_info=values
            )

            # 2. Audit record: Assigned if assigned
            if values.get('assigned_to'):
                log_asset_event(
                    db, new_id, 'ASSIGNED',
                    f"Device assigned to {values['assigned_to']}",
                    {
                        'assigned_to': values['assigned_to'],
                        'assigned_date': values.get('assigned_date', ''),
                        'department': values.get('department', ''),
                        'location': values.get('location', '')
                    },
                    asset_info=values
                )

            # 3. Audit record: Deprecated if registered as Deprecated/Retired
            if values['status'] in ('Deprecated', 'Retired'):
                reason = values.get('deprecation_reason') or values.get('notes') or 'Marked as Deprecated / Retired'
                log_asset_event(
                    db, new_id, 'DEPRECATED',
                    f"Device recorded as Deprecated: {reason}",
                    {
                        'deprecated_at': values['deprecated_at'],
                        'reason': reason
                    },
                    asset_info=values
                )

            emp_notif = None
            if values.get('assigned_to') or values.get('assigned_employee_id'):
                new_row = db.execute('SELECT * FROM assets WHERE id=?', (new_id,)).fetchone()
                emp_notif = _provision_and_notify_employee_assignment(
                    db,
                    emp_id=values.get('assigned_employee_id'),
                    assignee_name=values.get('assigned_to', ''),
                    assets_list=[serialize_asset(new_row)] if new_row else [values],
                )

        return jsonify(ok=True, id=new_id, employee_notification=emp_notif), 201
    except DB_INTEGRITY_ERRORS:
        return jsonify(error=f"Serial/Barcode '{values['serial_number']}' is already registered in the system"), 409

@app.put('/api/assets/<int:asset_id>')
@require_admin
def update_asset(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    raw_status = clean(data.get('status', ''))
    if raw_status and raw_status not in VALID_STATUSES:
        return jsonify(error=f"Invalid status '{raw_status}'. Allowed: {', '.join(VALID_STATUSES)}"), 400

    values = prepare_asset_values(data, default_status='Available')
    if not values['serial_number']:
        return jsonify(error='Serial Number / Service Tag is required'), 400

    now = datetime.now(UTC).isoformat()
    if values['status'] in ('Deprecated', 'Retired') and not values.get('deprecated_at'):
        values['deprecated_at'] = now

    try:
        with connect() as db:
            old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
            if not old:
                return jsonify(error='Asset not found'), 404

            for hf in CONFIG_UPDATE_FIELDS:
                if hf not in data and old.get(hf) not in (None, ''):
                    values[hf] = old.get(hf)

            resolve_employee_link(db, values)
            old_bill = old.get('bill_filename') or ''
            set_clause = ','.join(f'{f}=?' for f in FIELDS) + ',updated_at=?'
            cur = db.execute(
                f'UPDATE assets SET {set_clause} WHERE id=?',
                [values[f] for f in FIELDS] + [now, asset_id]
            )
            if old_bill and old_bill != (values.get('bill_filename') or ''):
                remove_unreferenced_bill_file(db, old_bill, exclude_asset_id=asset_id)

            # 1. Assignment and Reassignment change tracking
            old_assigned = str(old.get('assigned_to') or '').strip()
            new_assigned = str(values.get('assigned_to') or '').strip()
            if old_assigned != new_assigned:
                if old_assigned and new_assigned:
                    # Explicitly record device reassignment between staff members
                    log_asset_event(
                        db, asset_id, 'REASSIGNED',
                        f"Device reassigned to {new_assigned} (previously {old_assigned})",
                        {
                            'assigned_to': new_assigned,
                            'department': values.get('department', ''),
                            'location': values.get('location', ''),
                            'previous_assigned_to': old_assigned,
                            'previous_department': old.get('department', '')
                        },
                        asset_info=values
                    )
                elif new_assigned:
                    log_asset_event(
                        db, asset_id, 'ASSIGNED',
                        f"Device assigned to {new_assigned}",
                        {
                            'assigned_to': new_assigned,
                            'department': values.get('department', ''),
                            'location': values.get('location', '')
                        },
                        asset_info=values
                    )
                else:
                    log_asset_event(
                        db, asset_id, 'UNASSIGNED',
                        f"Device unassigned from {old_assigned}",
                        {
                            'previous_assigned_to': old_assigned,
                            'previous_department': old.get('department', '')
                        },
                        asset_info=values
                    )

            # 2. Deprecation / Status change tracking
            old_status = str(old.get('status') or '').strip()
            new_status = str(values.get('status') or '').strip()
            if new_status in ('Deprecated', 'Retired') and old_status not in ('Deprecated', 'Retired'):
                reason = values.get('deprecation_reason') or values.get('notes') or 'Device decommissioned / retired'
                log_asset_event(
                    db, asset_id, 'DEPRECATED',
                    f"Device deprecated / retired: {reason}",
                    {
                        'reason': reason,
                        'deprecated_at': values.get('deprecated_at') or now,
                        'notes': values.get('notes', ''),
                        'previous_status': old_status
                    },
                    asset_info=values
                )
            elif old_status != new_status:
                log_asset_event(
                    db, asset_id, 'STATUS_CHANGE',
                    f"Status changed from {old_status} to {new_status}",
                    {
                        'from': old_status,
                        'to': new_status
                    },
                    asset_info=values
                )

            # 3. Hardware / Spec change tracking
            all_diffs = compute_asset_diff(old, values)
            spec_diffs = [d for d in all_diffs if d['field'] not in ('assigned_to', 'department', 'status', 'deprecated_at', 'deprecation_reason')]
            if spec_diffs:
                field_summary = ', '.join(d['label'] for d in spec_diffs[:3])
                if len(spec_diffs) > 3:
                    field_summary += f" (+{len(spec_diffs) - 3} more)"
                log_asset_event(
                    db, asset_id, 'MODIFIED',
                    f"Configuration changed: {field_summary}",
                    {
                        'changes': spec_diffs
                    },
                    asset_info=values
                )

            emp_notif = None
            if old_assigned and old_assigned.lower() != new_assigned.lower():
                deassign_notif = _notify_employee_deassignment(
                    db,
                    emp_id=old.get('assigned_employee_id'),
                    assignee_name=old_assigned,
                    assets_list=[serialize_asset(old)],
                    new_status=new_status or 'Available',
                    reason='reassigned' if new_assigned else 'deassigned',
                )
                if not new_assigned:
                    emp_notif = deassign_notif
            if new_assigned and old_assigned.lower() != new_assigned.lower():
                upd_row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
                emp_notif = _provision_and_notify_employee_assignment(
                    db,
                    emp_id=values.get('assigned_employee_id'),
                    assignee_name=new_assigned,
                    assets_list=[serialize_asset(upd_row)] if upd_row else [values],
                )

        return jsonify(ok=True, employee_notification=emp_notif)
    except DB_INTEGRITY_ERRORS:
        return jsonify(error=f"Barcode '{values['barcode']}' already belongs to another asset"), 409

@app.delete('/api/assets/<int:asset_id>')
@require_super_admin
def delete_asset(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    now = datetime.now(UTC).isoformat()
    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404

        # Archive complete asset record snapshot in audit log so historical record is NEVER lost
        snap = serialize_asset(old)
        dev_label = f"{old.get('serial_number') or old.get('barcode')} ({old.get('manufacturer', '')} {old.get('model', '')})".strip()
        log_asset_event(
            db, None, 'DELETED',
            f"Device removed from catalog: {dev_label}",
            {
                'deleted_at': now,
                'snapshot': snap
            },
            asset_info=old
        )

        old_bill = old.get('bill_filename') or ''
        cur = db.execute('DELETE FROM assets WHERE id=?', (asset_id,))
        if cur.rowcount == 0:
            return jsonify(error='Asset not found'), 404
        if old_bill:
            remove_unreferenced_bill_file(db, old_bill)
        resequence_asset_ids(db)
    return jsonify(ok=True, message='Asset deleted and remaining device IDs resequenced in ascending order; archive preserved in audit logs')

@app.post('/api/assets/delete-all')
@app.delete('/api/assets')
@require_super_admin
def delete_all_assets():
    """
    Super Admin Only: Removes all devices from the assets catalog (with explicit confirmation).
    Optionally clears audit logs if clear_logs=True, cleans up bill files, and resets ID sequence.
    """
    data = request.get_json(silent=True) or {}
    confirm_text = str(data.get('confirm_text') or '').strip().upper()
    if confirm_text != 'DELETE ALL':
        return jsonify(error='Confirmation text "DELETE ALL" is required to remove all devices', ok=False), 400

    clear_logs = bool(data.get('clear_logs', False))
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        rows = db.execute('SELECT id, bill_filename FROM assets').fetchall()
        total_count = len(rows)
        bill_files = [r['bill_filename'] for r in rows if r.get('bill_filename')]

        cur = db.execute('DELETE FROM assets')
        deleted_count = cur.rowcount

        if clear_logs:
            db.execute('DELETE FROM asset_logs')
        elif deleted_count > 0:
            log_asset_event(
                db, None, 'DELETED',
                f"Bulk catalog wipe: {deleted_count} device(s) removed by Super Admin",
                {'deleted_count': deleted_count, 'deleted_at': now}
            )

        for bf in set(bill_files):
            remove_unreferenced_bill_file(db, bf)

        try:
            db.execute('ALTER TABLE assets AUTO_INCREMENT = 1')
        except Exception as ai_err:
            logger.warning(f"Could not reset assets AUTO_INCREMENT: {ai_err}")

    security_logger.warning(
        f"ALL_ASSETS_DELETED count={deleted_count} clear_logs={clear_logs} by='{get_current_actor()}' ip='{get_client_ip()}'"
    )
    return jsonify(
        ok=True,
        deleted_count=deleted_count or total_count,
        clear_logs=clear_logs,
        message=f"Removed all {deleted_count} device(s) from the catalog."
    )

@app.post('/api/quick-status/<int:asset_id>')
@require_admin
def quick_status(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    new_status = data.get('status', '').strip()
    if new_status not in VALID_STATUSES:
        return jsonify(error=f"Invalid status '{new_status}'. Allowed: {', '.join(VALID_STATUSES)}"), 400

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404

        old_status = old.get('status') or 'Available'
        if new_status in ('Deprecated', 'Retired'):
            dep_date = old.get('deprecated_at') or now
            reason = old.get('deprecation_reason') or 'Quick status set to Deprecated / Retired'
            db.execute(
                'UPDATE assets SET status=?, deprecated_at=?, deprecation_reason=?, updated_at=? WHERE id=?',
                (new_status, dep_date, reason, now, asset_id)
            )
            log_asset_event(
                db, asset_id, 'DEPRECATED',
                f"Device marked as {new_status}",
                {
                    'status': new_status,
                    'deprecated_at': dep_date,
                    'reason': reason,
                    'previous_status': old_status
                },
                asset_info=old
            )
        else:
            db.execute('UPDATE assets SET status=?, updated_at=? WHERE id=?', (new_status, now, asset_id))
            log_asset_event(
                db, asset_id, 'STATUS_CHANGE',
                f"Status updated to {new_status}",
                {
                    'from': old_status,
                    'to': new_status
                },
                asset_info=old
            )

    return jsonify(ok=True, status=new_status)

@app.post('/api/assets/<int:asset_id>/deprecate')
@require_admin
def deprecate_asset(asset_id):
    """
    Dedicated endpoint to deprecate/retire an asset with reasons, dates, and permanent audit records.
    """
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404

    data = request.get_json(silent=True) or {}
    reason = clean(data.get('reason', ''), 500) or 'Deprecated / Decommissioned'
    dep_date = clean(data.get('deprecated_at', ''), 100) or datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S')
    notes = clean(data.get('notes', ''), 2000)

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404

        existing_notes = old.get('notes') or ''
        combined_notes = existing_notes
        if notes and notes not in existing_notes:
            combined_notes = f"{existing_notes}\n[Deprecation Note: {notes}]".strip()

        db.execute(
            'UPDATE assets SET status=?, deprecated_at=?, deprecation_reason=?, notes=?, updated_at=? WHERE id=?',
            ('Deprecated', dep_date, reason, combined_notes, now, asset_id)
        )

        log_asset_event(
            db, asset_id, 'DEPRECATED',
            f"Device deprecated: {reason}",
            {
                'reason': reason,
                'deprecated_at': dep_date,
                'notes': notes,
                'previous_status': old.get('status'),
                'assigned_to': old.get('assigned_to'),
                'device_model': f"{old.get('manufacturer', '')} {old.get('model', '')}".strip()
            },
            asset_info=old
        )

    return jsonify(ok=True, message=f"Asset #{asset_id} deprecated successfully", deprecated_at=dep_date, reason=reason)

CONFIG_UPDATE_FIELDS = (
    'cpu', 'cpu_model',
    'ram', 'ram_vendor', 'ram_size', 'ram_serial',
    'storage', 'storage_vendor', 'storage_model', 'storage_serial', 'storage_size',
    'os_name', 'ip_address', 'mac_address',
    'motherboard', 'motherboard_mfg', 'motherboard_product', 'motherboard_serial',
    'device_name', 'hostname',
)

def _config_alert_changes(changes):
    """Return alert-worthy configuration changes, excluding routine IP changes."""
    if isinstance(changes, str):
        try:
            changes = json.loads(changes or '[]')
        except Exception:
            changes = []
    if not isinstance(changes, list):
        return []
    ip_labels = {'ip address', 'management ip address', 'printer network ip', 'imei / wi-fi ip'}
    return [
        change for change in changes
        if isinstance(change, dict)
        and str(change.get('field') or '').strip().lower() not in {'ip_address', 'ip'}
        and str(change.get('label') or '').strip().lower() not in ip_labels
    ]

_GENERIC_HARDWARE_IDS = {
    '', 'n/a', 'na', 'none', 'null', 'default', 'to be filled by o.e.m.',
    'system serial number', '0', '00000000', '00:00:00:00:00:00',
}


def _is_synthetic_fallback_serial(value):
    """Detects auto-generated non-OEM fallback serial tags (e.g. UB-xxx, WIN-xxx, HOST-xxx, IMP-xxx)."""
    val = clean(value)
    if not val:
        return True
    up = val.upper()
    if up.startswith(('UB-', 'WIN-', 'HOST-', 'IMP-')):
        return True
    return False


def _is_meaningful_hw_id(value):
    val = clean(value)
    if not val:
        return False
    low = val.lower()
    if low in _GENERIC_HARDWARE_IDS:
        return False
    if 'to be filled' in low:
        return False
    if _is_synthetic_fallback_serial(val):
        return False
    return True


def _find_existing_enrolled_asset(db, barcode, serial_number, motherboard_serial, mac_address, storage_serial='', device_name=''):
    """
    Locate an already-enrolled device so one physical device is only enrolled once.
    Handles non-root Linux fallback IDs (UB-*) and Windows fallback IDs (WIN-*) by
    falling back cleanly to MAC address, motherboard serial, or matching storage serial + hostname.
    """
    row = db.execute('SELECT * FROM assets WHERE barcode=?', (barcode,)).fetchone()
    if row:
        return row

    if _is_meaningful_hw_id(serial_number):
        row = db.execute(
            'SELECT * FROM assets WHERE UPPER(TRIM(serial_number))=UPPER(?) OR UPPER(TRIM(barcode))=UPPER(?) LIMIT 1',
            (serial_number, serial_number)
        ).fetchone()
        if row:
            return row

    if _is_meaningful_hw_id(motherboard_serial):
        row = db.execute(
            'SELECT * FROM assets WHERE UPPER(TRIM(motherboard_serial))=UPPER(?) LIMIT 1',
            (motherboard_serial,)
        ).fetchone()
        if row:
            return row

    if _is_meaningful_hw_id(mac_address):
        row = db.execute(
            'SELECT * FROM assets WHERE UPPER(TRIM(mac_address))=UPPER(?) LIMIT 1',
            (mac_address,)
        ).fetchone()
        if row:
            existing_sn = clean(row.get('serial_number'))
            # Only treat as distinct device if BOTH have real, non-synthetic OEM serials that differ
            if not (_is_meaningful_hw_id(serial_number) and _is_meaningful_hw_id(existing_sn) and serial_number.upper() != existing_sn.upper()):
                return row

    if _is_meaningful_hw_id(storage_serial) and clean(device_name):
        row = db.execute(
            'SELECT * FROM assets WHERE UPPER(TRIM(storage_serial))=UPPER(?) AND LOWER(TRIM(device_name))=LOWER(?) LIMIT 1',
            (storage_serial, clean(device_name))
        ).fetchone()
        if row:
            existing_sn = clean(row.get('serial_number'))
            if not (_is_meaningful_hw_id(serial_number) and _is_meaningful_hw_id(existing_sn) and serial_number.upper() != existing_sn.upper()):
                return row

    return None


@app.post('/api/autodiscover')
@require_admin
def autodiscover():
    """
    Automated enrollment endpoint called by Ubuntu/Windows Agent.
    Enforces one-time enrollment per physical device:
    - New devices are registered normally.
    - Already-enrolled devices NEVER have identity, category, status, assignment,
      location, notes, deprecation, or financial fields overwritten; only changed
      hardware/network/OS configuration fields are updated and raised as an alert.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    try:
        arranged = ai.arrange_agent_telemetry(data)
        data.update(arranged)
    except Exception:
        pass

    barcode = clean(data.get('barcode'))
    if not barcode:
        barcode = clean(data.get('serial_number'))
    if not barcode:
        return jsonify(error='Barcode or Serial Number required'), 400

    raw_serial = clean(data.get('serial_number'))
    values = prepare_asset_values(data, default_status='Available')
    values['barcode'] = barcode

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        existing = _find_existing_enrolled_asset(
            db,
            barcode=barcode,
            serial_number=raw_serial,
            motherboard_serial=values.get('motherboard_serial'),
            mac_address=values.get('mac_address'),
            storage_serial=values.get('storage_serial'),
            device_name=values.get('device_name'),
        )
        if existing:
            asset_id = existing['id']
            dev_label = (
                existing.get('device_name')
                or existing.get('hostname')
                or f"{existing.get('manufacturer') or ''} {existing.get('model') or ''}".strip()
                or existing.get('serial_number')
                or existing.get('barcode')
                or f"Asset #{asset_id}"
            )

            # Build candidate preserving ALL protected fields, updating ONLY meaningful config fields
            candidate = dict(existing)
            for cf in CONFIG_UPDATE_FIELDS:
                incoming_val = values.get(cf)
                if incoming_val in (None, ''):
                    continue
                if str(incoming_val).strip().lower() in _GENERIC_HARDWARE_IDS and str(existing.get(cf) or '').strip() not in ('', 'N/A', 'None'):
                    continue
                candidate[cf] = incoming_val

            all_diffs = compute_asset_diff(existing, candidate)
            config_diffs = [d for d in all_diffs if d['field'] in CONFIG_UPDATE_FIELDS]

            if config_diffs:
                alert_diffs = _config_alert_changes(config_diffs)
                changed_cols = [d['field'] for d in config_diffs]
                set_clause = ','.join(f'{c}=?' for c in changed_cols) + ',last_seen_at=?,updated_at=?'
                db.execute(
                    f'UPDATE assets SET {set_clause} WHERE id=?',
                    [candidate[c] for c in changed_cols] + [now, now, asset_id]
                )

                if alert_diffs:
                    field_summary = ', '.join(d['label'] for d in alert_diffs[:3])
                    if len(alert_diffs) > 3:
                        field_summary += f" (+{len(alert_diffs) - 3} more)"
                    alert_title = f"Configuration updated on re-enrollment: {dev_label} (#{asset_id})"
                    log_asset_event(
                        db, asset_id, 'MODIFIED',
                        f"ALERT: Configuration changed on re-enrollment ({field_summary})",
                        {'changes': alert_diffs, 'reenrollment_alert': True},
                        changed_by='Remote Agent',
                        asset_info=existing
                    )
                    cur_alert = db.execute(
                        '''INSERT INTO config_alerts
                           (asset_id, asset_barcode, asset_serial, device_name, alert_type, title, changes_json, source, is_dismissed, created_at)
                           VALUES (?, ?, ?, ?, 'CONFIG_CHANGED', ?, ?, 'Remote Agent', 0, ?)''',
                        (
                            asset_id,
                            existing.get('barcode') or '',
                            existing.get('serial_number') or '',
                            dev_label,
                            alert_title,
                            json.dumps(alert_diffs),
                            now,
                        )
                    )
                    alert_id = cur_alert.lastrowid
                    security_logger.warning(
                        f"CONFIG_ALERT asset_id={asset_id} device='{dev_label}' fields={[d['field'] for d in alert_diffs]} ip={get_client_ip()}"
                    )
                else:
                    field_summary = 'IP address updated'
                    alert_id = None
                    log_asset_event(
                        db, asset_id, 'MODIFIED',
                        'IP address updated on re-enrollment',
                        {'changes': config_diffs, 'reenrollment_alert': False},
                        changed_by='Remote Agent',
                        asset_info=existing
                    )
                return jsonify(
                    ok=True,
                    id=asset_id,
                    action='config_updated',
                    already_enrolled=True,
                    config_changed=True,
                    changes=config_diffs,
                    alert_id=alert_id,
                    alert_title=f"Already Enrolled — Configuration Alert (#{asset_id})" if alert_id else None,
                    alert_message=f"Device #{asset_id} ({dev_label}) is already enrolled. Only configuration updated ({field_summary}); identity, status, and assignment were preserved.",
                )

            # Record agent sync heartbeat (+ optional installed software inventory) without triggering false hardware alerts
            raw_sw = data.get('installed_software')
            if isinstance(raw_sw, list):
                sw_clean = [
                    {'name': clean(s.get('name'), 120), 'version': clean(s.get('version', ''), 60)}
                    for s in raw_sw[:80] if isinstance(s, dict) and clean(s.get('name'), 120)
                ]
                db.execute('UPDATE assets SET last_seen_at=?, installed_software=? WHERE id=?', (now, json.dumps(sw_clean), asset_id))
            else:
                db.execute('UPDATE assets SET last_seen_at=? WHERE id=?', (now, asset_id))
            return jsonify(
                ok=True,
                id=asset_id,
                action='already_enrolled',
                already_enrolled=True,
                config_changed=False,
                changes=[],
                alert_title=f"Already Enrolled — Asset #{asset_id}",
                alert_message=f"Device #{asset_id} ({dev_label}) is already enrolled with identical configuration. Heartbeat recorded; nothing was modified.",
            )

        else:
            resolve_employee_link(db, values)
            raw_sw = data.get('installed_software')
            sw_json = ''
            if isinstance(raw_sw, list):
                sw_clean = [
                    {'name': clean(s.get('name'), 120), 'version': clean(s.get('version', ''), 60)}
                    for s in raw_sw[:80] if isinstance(s, dict) and clean(s.get('name'), 120)
                ]
                sw_json = json.dumps(sw_clean)
            cols = ','.join(FIELDS) + ',installed_software,last_seen_at,created_at,updated_at'
            placeholders = ','.join(['?'] * (len(FIELDS) + 4))
            cur = db.execute(f'INSERT INTO assets ({cols}) VALUES ({placeholders})', [values[f] for f in FIELDS] + [sw_json, now, now, now])
            asset_id = cur.lastrowid
            action = 'registered'
            dev_title = f"{values.get('manufacturer', '')} {values.get('model', '')}".strip() or values.get('serial_number')
            log_asset_event(
                db, asset_id, 'REGISTERED',
                f"Device enrolled via Remote Agent: {dev_title}",
                {
                    'category': values.get('asset_type'),
                    'status': values.get('status'),
                    'specs': {k: values[k] for k in ('cpu', 'ram', 'storage', 'os_name') if values.get(k)}
                },
                changed_by='Remote Agent',
                asset_info=values
            )

    return jsonify(
        ok=True,
        id=asset_id,
        action=action,
        already_enrolled=False,
        config_changed=False,
        changes=[],
    )


@app.get('/api/alerts/config')
@require_admin
def list_config_alerts():
    """Return active (unacknowledged) configuration change alerts from device re-enrollments."""
    with connect() as db:
        rows = db.execute(
            '''SELECT id, asset_id, asset_barcode, asset_serial, device_name, alert_type, title, changes_json, source, created_at
               FROM config_alerts
               WHERE is_dismissed = 0
               ORDER BY id DESC
               LIMIT 25'''
        ).fetchall()
        alerts = []
        for r in rows:
            item = dict(r)
            item['changes'] = _config_alert_changes(item.get('changes_json'))
            if not item['changes']:
                continue
            item.pop('changes_json', None)
            alerts.append(item)
        return jsonify(alerts=alerts, total=len(alerts))


@app.post('/api/alerts/config/<int:alert_id>/dismiss')
@require_admin
def dismiss_config_alert(alert_id):
    now = datetime.now(UTC).isoformat()
    actor = get_current_actor()
    with connect() as db:
        cur = db.execute(
            'UPDATE config_alerts SET is_dismissed=1, dismissed_by=?, dismissed_at=? WHERE id=?',
            (actor, now, alert_id)
        )
        if cur.rowcount == 0:
            return jsonify(error='Alert not found'), 404
    return jsonify(ok=True)


@app.post('/api/alerts/config/dismiss-all')
@require_admin
def dismiss_all_config_alerts():
    now = datetime.now(UTC).isoformat()
    actor = get_current_actor()
    with connect() as db:
        db.execute(
            'UPDATE config_alerts SET is_dismissed=1, dismissed_by=?, dismissed_at=? WHERE is_dismissed=0',
            (actor, now)
        )
    return jsonify(ok=True)

@app.get('/api/logs')
@require_admin
def list_audit_logs():
    """
    Returns paginated system-wide device lifecycle & audit logs.
    Filterable by action_type, asset_id, or search query.
    """
    action = clean(request.args.get('action', ''), 50)
    q = clean(request.args.get('q', ''), 100)
    asset_id = request.args.get('asset_id', type=int)
    limit = min(max(request.args.get('limit', default=50, type=int), 1), 200)
    offset = max(request.args.get('offset', default=0, type=int), 0)

    conditions = []
    params = []

    if action and action.lower() != 'all':
        conditions.append('action_type = ?')
        params.append(action)

    if asset_id:
        conditions.append('asset_id = ?')
        params.append(asset_id)

    if q:
        term = f"%{q}%"
        conditions.append('(asset_serial LIKE ? OR asset_barcode LIKE ? OR device_name LIKE ? OR title LIKE ? OR details LIKE ? OR changed_by LIKE ?)')
        params.extend([term, term, term, term, term, term])

    where_clause = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''

    with connect() as db:
        total = db.execute(f'SELECT COUNT(*) FROM asset_logs{where_clause}', params).fetchone()[0]
        rows = db.execute(
            f'SELECT * FROM asset_logs{where_clause} ORDER BY id DESC LIMIT ? OFFSET ?',
            params + [limit, offset]
        ).fetchall()

    logs = []
    for r in rows:
        d = dict(r)
        try:
            if d.get('details'):
                d['parsed_details'] = json.loads(d['details'])
        except Exception:
            d['parsed_details'] = None
        logs.append(d)

    return jsonify(ok=True, logs=logs, total=total, limit=limit, offset=offset)

@app.get('/api/logs/devices')
@require_admin
def list_device_activity_summaries():
    """
    Returns one concise summary row per device showing its latest activity,
    total event count, and current device status/assignee.
    """
    action = clean(request.args.get('action', ''), 50)
    q = clean(request.args.get('q', ''), 100).lower()

    conditions = []
    params = []
    if action and action.lower() != 'all':
        conditions.append('action_type = ?')
        params.append(action)

    where_clause = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''

    with connect() as db:
        rows = db.execute(
            f'SELECT * FROM asset_logs{where_clause} ORDER BY id DESC LIMIT 2500',
            params
        ).fetchall()
        asset_rows = db.execute(
            'SELECT id, serial_number, barcode, device_name, manufacturer, model, asset_type, status, assigned_to FROM assets'
        ).fetchall()

    assets_by_id = {r['id']: dict(r) for r in asset_rows}
    assets_by_serial = {}
    for r in asset_rows:
        sn = (r.get('serial_number') or '').strip().lower()
        bc = (r.get('barcode') or '').strip().lower()
        if sn:
            assets_by_serial[sn] = dict(r)
        if bc:
            assets_by_serial[bc] = dict(r)

    groups = {}
    group_order = []

    for r in rows:
        serial = (r.get('asset_serial') or r.get('asset_barcode') or '').strip()
        aid = r.get('asset_id')
        matched_asset = assets_by_id.get(aid) if aid else None
        if not matched_asset and serial:
            matched_asset = assets_by_serial.get(serial.lower())

        if matched_asset:
            gkey = f"asset:{matched_asset['id']}"
            eff_aid = matched_asset['id']
        elif serial:
            gkey = f"serial:{serial.lower()}"
            eff_aid = aid
        else:
            gkey = f"id:{aid or r['id']}"
            eff_aid = aid

        if gkey not in groups:
            dev_name = (
                (matched_asset.get('device_name') if matched_asset else None)
                or r.get('device_name')
                or (f"{matched_asset.get('manufacturer', '')} {matched_asset.get('model', '')}".strip() if matched_asset else '')
                or serial
                or f"Asset #{eff_aid or r['id']}"
            )
            groups[gkey] = {
                'group_key': gkey,
                'asset_id': eff_aid,
                'asset_serial': (matched_asset.get('serial_number') if matched_asset else None) or serial,
                'asset_barcode': (matched_asset.get('barcode') if matched_asset else None) or (r.get('asset_barcode') or ''),
                'device_name': dev_name,
                'model_label': f"{matched_asset.get('manufacturer', '')} {matched_asset.get('model', '')}".strip() if matched_asset else '',
                'asset_type': matched_asset.get('asset_type', '') if matched_asset else '',
                'asset_status': matched_asset.get('status', 'Available') if matched_asset else 'Removed / Archived',
                'assigned_to': matched_asset.get('assigned_to', '') if matched_asset else '',
                'is_active_asset': bool(matched_asset),
                'total_events': 0,
                'latest_log_id': r['id'],
                'latest_action': r.get('action_type') or 'MODIFIED',
                'latest_title': r.get('title') or '',
                'latest_timestamp': r.get('timestamp') or '',
                'latest_changed_by': r.get('changed_by') or 'Admin',
                'searchable_blob': '',
            }
            group_order.append(gkey)

        g = groups[gkey]
        g['total_events'] += 1
        g['searchable_blob'] += f" {r.get('title') or ''} {r.get('details') or ''} {r.get('changed_by') or ''}"

    devices = []
    for gkey in group_order:
        g = groups[gkey]
        if q:
            haystack = (
                f"{g['asset_serial']} {g['asset_barcode']} {g['device_name']} "
                f"{g['model_label']} {g['assigned_to']} {g['latest_title']} {g['searchable_blob']}"
            ).lower()
            if q not in haystack:
                continue
        g.pop('searchable_blob', None)
        devices.append(g)

    return jsonify(ok=True, devices=devices, total_devices=len(devices), total_events=len(rows))

def _parse_log_rows(rows):
    logs = []
    for r in rows:
        d = dict(r)
        try:
            if d.get('details'):
                d['parsed_details'] = json.loads(d['details'])
        except Exception:
            d['parsed_details'] = None
        logs.append(d)
    return logs

def _fetch_device_logs_payload(db, asset_id=None, serial='', barcode=''):
    asset = None
    if asset_id:
        asset = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
    if not asset and (serial or barcode):
        lookup_code = serial or barcode
        asset = db.execute(
            'SELECT * FROM assets WHERE serial_number=? OR barcode=? LIMIT 1',
            (lookup_code, lookup_code)
        ).fetchone()

    asset_dict = serialize_asset(asset) if asset else None
    if asset_dict:
        attach_employee_details(db, [asset_dict])
        eff_id = asset_dict['id']
        eff_serial = asset_dict.get('serial_number') or serial or ''
        eff_barcode = asset_dict.get('barcode') or barcode or ''
    else:
        eff_id = asset_id
        eff_serial = serial or ''
        eff_barcode = barcode or ''

    conditions = []
    params = []
    if eff_id:
        conditions.append('asset_id=?')
        params.append(eff_id)
    if eff_serial:
        conditions.append('asset_serial=?')
        params.append(eff_serial)
    if eff_barcode:
        conditions.append('asset_barcode=?')
        params.append(eff_barcode)

    if not conditions:
        return asset_dict, []

    rows = db.execute(
        f"SELECT * FROM asset_logs WHERE {' OR '.join(conditions)} ORDER BY id DESC LIMIT 300",
        params
    ).fetchall()
    return asset_dict, _parse_log_rows(rows)

@app.get('/api/logs/device')
@protected
def get_device_logs_by_ref():
    """Returns full activity timeline for a device by asset_id, serial, or barcode."""
    asset_id = request.args.get('asset_id', type=int)
    serial = clean(request.args.get('serial', ''), 255)
    barcode = clean(request.args.get('barcode', ''), 255)
    if not asset_id and not serial and not barcode:
        return jsonify(error='asset_id or serial required'), 400
    ctx = get_current_user_context()
    with connect() as db:
        asset_dict, logs = _fetch_device_logs_payload(db, asset_id=asset_id, serial=serial, barcode=barcode)
        if ctx and ctx.get('role') == 'user':
            if not asset_dict or not user_owns_asset(db, ctx, asset_dict):
                return jsonify(error='Forbidden: You can only view activity logs for your own assigned assets', ok=False), 403
    return jsonify(ok=True, asset=asset_dict, logs=logs)

@app.get('/api/assets/<int:asset_id>/logs')
@protected
def get_asset_logs(asset_id):
    """
    Returns complete chronological history & lifecycle logs for a specific asset.
    Supports active assets and historical records of removed/deleted assets.
    """
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        asset_dict, logs = _fetch_device_logs_payload(db, asset_id=asset_id)
        if ctx and ctx.get('role') == 'user':
            if not asset_dict or not user_owns_asset(db, ctx, asset_dict):
                return jsonify(error='Forbidden: You can only view activity logs for your own assigned assets', ok=False), 403
    return jsonify(ok=True, asset=asset_dict, logs=logs)

@app.delete('/api/assets/<int:asset_id>/logs')
@require_super_admin
def clear_asset_logs(asset_id):
    """
    Permanently deletes all audit history & lifecycle logs for a specific asset.
    """
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    with connect() as db:
        asset = db.execute('SELECT barcode, serial_number FROM assets WHERE id=?', (asset_id,)).fetchone()
        if asset:
            serial = asset.get('serial_number') or ''
            barcode = asset.get('barcode') or ''
            cur = db.execute(
                'DELETE FROM asset_logs WHERE asset_id=? OR (asset_serial=? AND asset_serial != "") OR (asset_barcode=? AND asset_barcode != "")',
                (asset_id, serial, barcode)
            )
        else:
            cur = db.execute('DELETE FROM asset_logs WHERE asset_id=?', (asset_id,))
    return jsonify(ok=True, message=f'Successfully deleted {cur.rowcount} history records for asset #{asset_id}', deleted_count=cur.rowcount)

@app.delete('/api/logs/<int:log_id>')
@require_super_admin
def delete_single_log(log_id):
    """
    Permanently deletes a single audit log entry by ID.
    """
    if log_id <= 0:
        return jsonify(error='Invalid log ID'), 400
    with connect() as db:
        cur = db.execute('DELETE FROM asset_logs WHERE id=?', (log_id,))
        if cur.rowcount == 0:
            return jsonify(error='Log entry not found'), 404
    return jsonify(ok=True, message='Log entry deleted successfully', id=log_id)

@app.delete('/api/logs')
@app.post('/api/logs/clear-all')
@require_super_admin
def clear_all_logs():
    """
    Permanently clears all audit logs or logs matching asset_id.
    """
    data = request.get_json(silent=True) or {}
    asset_id = data.get('asset_id')
    with connect() as db:
        if asset_id:
            cur = db.execute('DELETE FROM asset_logs WHERE asset_id=?', (asset_id,))
        else:
            cur = db.execute('DELETE FROM asset_logs')
    return jsonify(ok=True, message='Audit logs cleared successfully', deleted_count=cur.rowcount)

@app.get('/api/export-logs.xlsx')
@require_admin
def export_logs_excel():
    """
    Exports complete system audit trail and deprecation records to an Excel workbook.
    """
    action = clean(request.args.get('action', ''), 50)
    q = clean(request.args.get('q', ''), 100)

    conditions = []
    params = []
    if action and action.lower() != 'all':
        conditions.append('action_type = ?')
        params.append(action)
    if q:
        term = f"%{q}%"
        conditions.append('(asset_serial LIKE ? OR asset_barcode LIKE ? OR device_name LIKE ? OR title LIKE ? OR details LIKE ? OR changed_by LIKE ?)')
        params.extend([term, term, term, term, term, term])

    where_clause = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''

    with connect() as db:
        rows = db.execute(f'SELECT * FROM asset_logs{where_clause} ORDER BY id DESC LIMIT 2000', params).fetchall()

    output = io.BytesIO()
    wb = xlsxwriter.Workbook(output, {'in_memory': True})
    ws = wb.add_worksheet('Audit Trail')

    hdr_fmt = wb.add_format({
        'bold': True, 'font_name': 'Arial', 'font_size': 10,
        'bg_color': '#1E293B', 'font_color': '#FFFFFF',
        'align': 'center', 'valign': 'vcenter', 'border': 1
    })
    cell_fmt = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'valign': 'vcenter', 'border': 1})
    date_fmt = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'align': 'center', 'valign': 'vcenter', 'border': 1})

    badge_assigned = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#EFF6FF', 'font_color': '#1D4ED8', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_reassigned = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#EEF2FF', 'font_color': '#4338CA', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_unassigned = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#F1F5F9', 'font_color': '#475569', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_deprecated = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#FEF2F2', 'font_color': '#991B1B', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_modified = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#F0FDF4', 'font_color': '#166534', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_registered = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#FFFBEB', 'font_color': '#92400E', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_deleted = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#FEE2E2', 'font_color': '#B91C1C', 'align': 'center', 'valign': 'vcenter', 'border': 1})
    badge_status = wb.add_format({'font_name': 'Arial', 'font_size': 9, 'bold': True, 'bg_color': '#F3E8FF', 'font_color': '#6B21A8', 'align': 'center', 'valign': 'vcenter', 'border': 1})

    headers = ['Log ID', 'Timestamp (UTC)', 'Action Type', 'Serial / Barcode', 'Device Name', 'Activity / Title', 'Changed By', 'Event Details']
    ws.set_row(0, 26)
    for i, h in enumerate(headers):
        ws.write(0, i, h, hdr_fmt)

    for row_idx, r in enumerate(rows, start=1):
        ws.set_row(row_idx, 20)
        ws.write_number(row_idx, 0, r['id'], cell_fmt)
        ws.write_string(row_idx, 1, str(r['timestamp'] or ''), date_fmt)

        act = str(r['action_type'] or '')
        act_fmt = (
            badge_assigned if act == 'ASSIGNED' else (
                badge_reassigned if act == 'REASSIGNED' else (
                    badge_unassigned if act == 'UNASSIGNED' else (
                        badge_deprecated if act == 'DEPRECATED' else (
                            badge_modified if act == 'MODIFIED' else (
                                badge_registered if act == 'REGISTERED' else (
                                    badge_deleted if act == 'DELETED' else (
                                        badge_status if act == 'STATUS_CHANGE' else cell_fmt
                                    )
                                )
                            )
                        )
                    )
                )
            )
        )
        ws.write_string(row_idx, 2, act, act_fmt)
        ws.write_string(row_idx, 3, str(r['asset_serial'] or r['asset_barcode'] or ''), cell_fmt)
        ws.write_string(row_idx, 4, str(r['device_name'] or ''), cell_fmt)
        ws.write_string(row_idx, 5, str(r['title'] or ''), cell_fmt)
        ws.write_string(row_idx, 6, str(r['changed_by'] or 'Admin'), cell_fmt)
        ws.write_string(row_idx, 7, str(r['details'] or ''), cell_fmt)

    ws.freeze_panes(1, 0)
    ws.autofilter(0, 0, max(len(rows), 1), len(headers) - 1)
    ws.set_column(0, 0, 8)
    ws.set_column(1, 1, 24)
    ws.set_column(2, 2, 16)
    ws.set_column(3, 3, 22)
    ws.set_column(4, 4, 25)
    ws.set_column(5, 5, 35)
    ws.set_column(6, 6, 16)
    ws.set_column(7, 7, 50)

    wb.close()
    output.seek(0)
    filename = f"IT_Asset_Audit_Log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    return send_file(
        output,
        as_attachment=True,
        download_name=filename,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )

@app.get('/api/export.xlsx')
@protected
def export_excel():
    q = clean(request.args.get('q'), 100)
    status_filter = clean(request.args.get('status'), 50)
    type_filter = clean(request.args.get('type'), 50)
    os_filter = clean(request.args.get('os'), 50)
    os_version = clean(request.args.get('os_version'), 100)
    ctx = get_current_user_context()

    query, params = build_assets_query(q, status_filter, type_filter, os_filter, os_version)

    raw_ids = clean(request.args.get('ids', ''), 1000)
    selected_ids = []
    if raw_ids:
        for tok in raw_ids.split(','):
            val = ai.to_int(tok.strip(), None)
            if val and val > 0:
                selected_ids.append(val)

    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        extra_sql = ''
        extra_params = []
        if selected_ids:
            extra_sql = f" AND id IN ({','.join(['?'] * len(selected_ids))})"
            extra_params = selected_ids
        rows = db.execute(f"{query}{scope_sql}{extra_sql} ORDER BY id ASC", params + scope_params + extra_params).fetchall()

    output = io.BytesIO()
    wb = xlsxwriter.Workbook(output, {'in_memory': True})
    ws = wb.add_worksheet('IT Inventory')

    # Premium styling
    hdr_fmt = wb.add_format({
        'bold': True,
        'font_name': 'Arial',
        'font_size': 11,
        'font_color': '#FFFFFF',
        'bg_color': '#1E3A8A',
        'border': 1,
        'border_color': '#CBD5E1',
        'align': 'center',
        'valign': 'vcenter'
    })
    
    cell_fmt = wb.add_format({
        'font_name': 'Arial',
        'font_size': 10,
        'border': 1,
        'border_color': '#E2E8F0',
        'valign': 'vcenter'
    })

    id_fmt = wb.add_format({
        'font_name': 'Arial',
        'font_size': 10,
        'bold': True,
        'align': 'center',
        'border': 1,
        'border_color': '#E2E8F0'
    })

    status_available = wb.add_format({'font_name': 'Arial', 'font_size': 10, 'bg_color': '#DCFCE7', 'font_color': '#166534', 'bold': True, 'border': 1, 'border_color': '#E2E8F0', 'align': 'center'})
    status_assigned = wb.add_format({'font_name': 'Arial', 'font_size': 10, 'bg_color': '#DBEAFE', 'font_color': '#1E40AF', 'bold': True, 'border': 1, 'border_color': '#E2E8F0', 'align': 'center'})
    status_repair = wb.add_format({'font_name': 'Arial', 'font_size': 10, 'bg_color': '#FEF3C7', 'font_color': '#92400E', 'bold': True, 'border': 1, 'border_color': '#E2E8F0', 'align': 'center'})
    status_retired = wb.add_format({'font_name': 'Arial', 'font_size': 10, 'bg_color': '#F1F5F9', 'font_color': '#475569', 'bold': True, 'border': 1, 'border_color': '#E2E8F0', 'align': 'center'})

    cols = [
        'id', 'asset_type', 'device_name', 'os_name', 'mac_address', 'ip_address', 'cpu', 'ram_vendor', 'ram_size', 'ram_serial',
        'storage_vendor', 'storage_model', 'storage_serial', 'storage_size',
        'motherboard_mfg', 'motherboard_product', 'motherboard_serial',
        'serial_number', 'manufacturer', 'model',
        'assigned_to', 'assigned_date', 'status',
        'invoice_number', 'purchase_date', 'vendor_name', 'vendor_details',
        'currency', 'purchase_price', 'depreciation_method', 'useful_life_years',
        'salvage_value', 'depreciated_value', 'warranty_months', 'warranty_expiry', 'warranty_status',
        'deprecated_at', 'deprecation_reason', 'notes', 'created_at'
    ]
    col_titles = {
        'id': 'Asset ID',
        'asset_type': 'Device Type',
        'device_name': 'Hostname',
        'os_name': 'Operating System',
        'mac_address': 'MAC Address',
        'ip_address': 'IP Address',
        'cpu': 'CPU Model',
        'ram_vendor': 'RAM Vendor',
        'ram_size': 'RAM Size',
        'ram_serial': 'RAM Serial No.',
        'storage_vendor': 'Storage Vendor',
        'storage_model': 'Storage Model',
        'storage_serial': 'Storage Serial No.',
        'storage_size': 'Storage Size',
        'motherboard_mfg': 'Motherboard Manufacturer',
        'motherboard_product': 'Motherboard Product',
        'motherboard_serial': 'Motherboard Serial No.',
        'serial_number': 'Serial Number',
        'manufacturer': 'Manufacturer',
        'model': 'Model',
        'assigned_to': 'User Name',
        'assigned_date': 'Assign Date',
        'status': 'Status',
        'invoice_number': 'Invoice / Bill No.',
        'purchase_date': 'Purchase Date',
        'vendor_name': 'Vendor Name',
        'vendor_details': 'Vendor Details',
        'currency': 'Currency',
        'purchase_price': 'Purchase Price',
        'depreciation_method': 'Depreciation Method',
        'useful_life_years': 'Useful Life (Yrs)',
        'salvage_value': 'Salvage Value',
        'depreciated_value': 'Current Depreciated Value',
        'warranty_months': 'Warranty (Months)',
        'warranty_expiry': 'Warranty Expiry',
        'warranty_status': 'Warranty Status',
        'deprecated_at': 'Deprecation Date',
        'deprecation_reason': 'Deprecation Reason',
        'notes': 'Remarks & Telemetry',
        'created_at': 'Discovered At'
    }

    ws.set_row(0, 28)
    for col_idx, col in enumerate(cols):
        title = col_titles.get(col, col.replace('_', ' ').title())
        ws.write(0, col_idx, title, hdr_fmt)

    for row_idx, raw_row in enumerate(rows, start=1):
        row = serialize_asset(raw_row)
        ws.set_row(row_idx, 20)
        for col_idx, key in enumerate(cols):
            val = row.get(key, '')
            if key == 'id':
                ws.write_number(row_idx, col_idx, val, id_fmt)
            elif key in ('purchase_price', 'salvage_value', 'depreciated_value', 'useful_life_years', 'warranty_months'):
                if val is not None and val != '':
                    ws.write_number(row_idx, col_idx, float(val), cell_fmt)
                else:
                    ws.write_string(row_idx, col_idx, '', cell_fmt)
            elif key == 'status':
                st = str(val or '')
                if st and st[0] in ('=', '+', '-', '@', '\t', '\r'):
                    st = "'" + st
                fmt = status_available if st == 'Available' else (
                    status_assigned if st == 'Assigned' else (
                        status_repair if 'Repair' in st else status_retired
                    )
                )
                ws.write_string(row_idx, col_idx, st, fmt)
            else:
                str_val = str(val if val is not None else '')
                # Prevent CSV/Excel Formula Injection (CWE-1236)
                if str_val and str_val[0] in ('=', '+', '-', '@', '\t', '\r'):
                    str_val = "'" + str_val
                ws.write_string(row_idx, col_idx, str_val, cell_fmt)

    ws.freeze_panes(1, 0)
    ws.autofilter(0, 0, max(len(rows), 1), len(cols) - 1)

    col_widths = {
        'id': 9, 'asset_type': 15, 'device_name': 18, 'os_name': 24, 'mac_address': 19,
        'ip_address': 16, 'cpu': 32, 'ram_vendor': 20, 'ram_size': 12, 'ram_serial': 20,
        'storage_vendor': 18, 'storage_model': 24, 'storage_serial': 20, 'storage_size': 14,
        'motherboard_mfg': 22, 'motherboard_product': 20, 'motherboard_serial': 22,
        'serial_number': 22, 'manufacturer': 20, 'model': 22, 'assigned_to': 18,
        'assigned_date': 14, 'status': 14, 'deprecated_at': 20, 'deprecation_reason': 24,
        'notes': 36, 'created_at': 24,
    }
    for col_idx, key in enumerate(cols):
        ws.set_column(col_idx, col_idx, col_widths.get(key, 18))

    wb.close()
    output.seek(0)

    filename = f"IT_Assets_Inventory_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
    return send_file(
        output,
        as_attachment=True,
        download_name=filename,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )


# =============================================================================
# EMPLOYEE DIRECTORY, BULK UPLOAD & DIRECT ASSET ASSIGN / DEASSIGN
# =============================================================================

def _build_employee_payload(data: dict) -> dict:
    return {
        'employee_code': clean(data.get('employee_code', ''), 100),
        'name': clean(data.get('name', ''), 255),
        'email': clean(data.get('email', ''), 255),
        'phone': clean(data.get('phone', ''), 100),
        'designation': clean(data.get('designation', ''), 255),
        'department': clean(data.get('department', ''), 255),
        'location': clean(data.get('location', ''), 255),
        'joining_date': ai.normalize_date_str(data.get('joining_date', '')),
        'status': 'Inactive' if str(data.get('status', '')).strip().lower() == 'inactive' else 'Active',
        'notes': clean(data.get('notes', ''), 2000),
    }

def _employee_phone_error(phone: str) -> str | None:
    value = str(phone or '').strip()
    if not re.fullmatch(r'[0-9]{10}', value):
        return 'Phone number must contain exactly 10 digits.'
    return None

def _enrich_employees_with_assets(db, emp_rows: list) -> list:
    asset_rows = db.execute(
        '''SELECT id, serial_number, barcode, manufacturer, model, asset_type, status,
                  assigned_to, assigned_employee_id, assigned_date, department, location
           FROM assets ORDER BY id ASC'''
    ).fetchall()
    by_id = {}
    by_name = {}
    for ar in asset_rows:
        ad = dict(ar)
        eid = ad.get('assigned_employee_id')
        aname = (ad.get('assigned_to') or '').strip().lower()
        if eid:
            by_id.setdefault(eid, []).append(ad)
        elif aname:
            by_name.setdefault(aname, []).append(ad)

    result = []
    for er in emp_rows:
        ed = dict(er)
        assigned = list(by_id.get(ed['id'], []))
        seen_ids = {a['id'] for a in assigned}
        emp_name_key = (ed.get('name') or '').strip().lower()
        if emp_name_key and emp_name_key in by_name:
            for a in by_name[emp_name_key]:
                if a['id'] not in seen_ids:
                    assigned.append(a)
        ed['assigned_assets'] = assigned
        ed['assigned_count'] = len(assigned)
        result.append(ed)
    return result

@app.get('/api/employees')
@require_admin
def list_employees():
    q = clean(request.args.get('q', ''), 100)
    dept = clean(request.args.get('department', ''), 100)
    status_filter = clean(request.args.get('status', ''), 50)

    conditions = []
    params = []
    if q:
        like = f"%{q}%"
        conditions.append('(name LIKE ? OR email LIKE ? OR employee_code LIKE ? OR designation LIKE ? OR department LIKE ? OR location LIKE ? OR phone LIKE ?)')
        params.extend([like] * 7)
    if dept and dept.lower() != 'all':
        conditions.append('department = ?')
        params.append(dept)
    if status_filter and status_filter.lower() != 'all':
        conditions.append('status = ?')
        params.append(status_filter)

    where_clause = (' WHERE ' + ' AND '.join(conditions)) if conditions else ''

    with connect() as db:
        rows = db.execute(f'SELECT * FROM employees{where_clause} ORDER BY name ASC, id DESC LIMIT 1000', params).fetchall()
        total_count = db.execute('SELECT COUNT(*) FROM employees').fetchone()[0]
        dept_rows = db.execute('SELECT DISTINCT department FROM employees WHERE department != "" ORDER BY department ASC').fetchall()
        enriched = _enrich_employees_with_assets(db, rows)

    return jsonify(
        ok=True,
        employees=enriched,
        total=total_count,
        departments=[r['department'] for r in dept_rows if r.get('department')],
    )

@app.post('/api/employees')
@require_admin
def create_employee():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400
    emp = _build_employee_payload(data)
    if not emp['name']:
        return jsonify(error='Employee name is required'), 400
    phone_error = _employee_phone_error(emp['phone'])
    if phone_error:
        return jsonify(error=phone_error), 400

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        cur = db.execute(
            '''INSERT INTO employees (employee_code, name, email, phone, designation, department, location, joining_date, status, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (
                emp['employee_code'], emp['name'], emp['email'], emp['phone'],
                emp['designation'], emp['department'], emp['location'],
                emp['joining_date'], emp['status'], emp['notes'], now, now
            )
        )
        new_id = cur.lastrowid
        db.execute(
            'UPDATE assets SET assigned_employee_id=? WHERE assigned_employee_id IS NULL AND LOWER(assigned_to)=LOWER(?)',
            (new_id, emp['name'])
        )
        row = db.execute('SELECT * FROM employees WHERE id=?', (new_id,)).fetchone()
        enriched = _enrich_employees_with_assets(db, [row])[0]
    return jsonify(ok=True, id=new_id, employee=enriched), 201

@app.put('/api/employees/<int:emp_id>')
@require_admin
def update_employee(emp_id):
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400
    emp = _build_employee_payload(data)
    if not emp['name']:
        return jsonify(error='Employee name is required'), 400
    phone_error = _employee_phone_error(emp['phone'])
    if phone_error:
        return jsonify(error=phone_error), 400

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        old = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if not old:
            return jsonify(error='Employee not found'), 404
        db.execute(
            '''UPDATE employees
               SET employee_code=?, name=?, email=?, phone=?, designation=?, department=?, location=?, joining_date=?, status=?, notes=?, updated_at=?
               WHERE id=?''',
            (
                emp['employee_code'], emp['name'], emp['email'], emp['phone'],
                emp['designation'], emp['department'], emp['location'],
                emp['joining_date'], emp['status'], emp['notes'], now, emp_id
            )
        )
        # Keep linked user account email/name synced with employee profile
        if emp['email']:
            dup_email_user = db.execute(
                'SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND (employee_id IS NULL OR employee_id != ?)',
                (emp['email'], emp_id)
            ).fetchone()
            if not dup_email_user:
                db.execute(
                    'UPDATE users SET email=?, full_name=CASE WHEN full_name="" THEN ? ELSE full_name END, updated_at=? WHERE employee_id=?',
                    (emp['email'], emp['name'], now, emp_id)
                )
        # Keep assigned assets' display name synced if employee name changed
        if emp['name'] != (old.get('name') or ''):
            db.execute('UPDATE assets SET assigned_to=? WHERE assigned_employee_id=?', (emp['name'], emp_id))
        row = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        enriched = _enrich_employees_with_assets(db, [row])[0]
    return jsonify(ok=True, employee=enriched)

@app.delete('/api/employees/<int:emp_id>')
@require_super_admin
def delete_employee(emp_id):
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    with connect() as db:
        old = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if not old:
            return jsonify(error='Employee not found'), 404

        # Remove the linked employee portal account as well as the directory row.
        # Deleting the user row invalidates existing sessions and password setup links.
        email = (old.get('email') or '').strip()
        linked_users = db.execute(
            '''SELECT id FROM users
               WHERE role='user' AND (employee_id=? OR (? != '' AND LOWER(email)=LOWER(?)))''',
            (emp_id, email, email)
        ).fetchall()
        user_ids = [int(row['id']) for row in linked_users]

        db.execute('UPDATE assets SET assigned_employee_id=NULL WHERE assigned_employee_id=?', (emp_id,))
        db.execute('UPDATE license_assignments SET employee_id=NULL WHERE employee_id=?', (emp_id,))
        if user_ids:
            placeholders = ','.join(['?'] * len(user_ids))
            db.execute(
                f'''UPDATE handover_requests
                    SET employee_id=NULL, requested_by_user_id=NULL
                    WHERE employee_id=? OR requested_by_user_id IN ({placeholders})''',
                [emp_id, *user_ids]
            )
            db.execute(f'DELETE FROM users WHERE id IN ({placeholders})', user_ids)
        else:
            db.execute('UPDATE handover_requests SET employee_id=NULL WHERE employee_id=?', (emp_id,))
        db.execute('DELETE FROM employees WHERE id=?', (emp_id,))
    return jsonify(ok=True, message=f"Employee '{old.get('name')}' and linked portal login deleted")

@app.post('/api/employees/<int:emp_id>/reset-password')
@require_super_admin
def super_admin_reset_employee_password(emp_id):
    """Allows a Super Admin to reset an employee's portal password directly or send them a reset link."""
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    data = request.get_json(silent=True) or {}
    mode = clean(data.get('mode', ''), 20).lower()
    new_password = str(data.get('new_password') or data.get('password') or '').strip()
    notify_email = bool(data.get('notify_email', False))
    if not mode:
        mode = 'set' if new_password else 'link'

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        emp = db.execute('SELECT * FROM employees WHERE id=? LIMIT 1', (emp_id,)).fetchone()
        if not emp:
            return jsonify(error='Employee not found'), 404
        emp_email = (emp.get('email') or '').strip()
        emp_name = (emp.get('name') or 'Employee').strip()

        urow = db.execute('SELECT * FROM users WHERE employee_id=? LIMIT 1', (emp_id,)).fetchone()
        if not urow and emp_email:
            urow = db.execute('SELECT * FROM users WHERE LOWER(email)=LOWER(?) LIMIT 1', (emp_email,)).fetchone()
            if urow and not urow.get('employee_id'):
                db.execute('UPDATE users SET employee_id=?, updated_at=? WHERE id=?', (emp_id, now, urow['id']))

        created = False
        if not urow:
            uname = _build_unique_username(db, emp_email, emp.get('employee_code') or '', emp_name)
            cur = db.execute(
                '''INSERT INTO users (username, full_name, email, password_hash, role, employee_id, is_active, session_version, created_at, updated_at)
                   VALUES (?, ?, ?, ?, 'user', ?, 1, 1, ?, ?)''',
                (uname, emp_name, emp_email, generate_password_hash(secrets.token_urlsafe(24)), emp_id, now, now)
            )
            urow = db.execute('SELECT * FROM users WHERE id=?', (cur.lastrowid,)).fetchone()
            created = True
        elif emp_email and (urow.get('email') or '').strip().lower() != emp_email.lower():
            conflict = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (emp_email, urow['id'])).fetchone()
            if not conflict:
                db.execute('UPDATE users SET email=?, updated_at=? WHERE id=?', (emp_email, now, urow['id']))
                urow = db.execute('SELECT * FROM users WHERE id=?', (urow['id'],)).fetchone()

        if mode == 'set':
            pw_err = validate_password_strength(new_password)
            if pw_err:
                return jsonify(error=pw_err), 400
            new_sv = int(urow.get('session_version') or 1) + 1
            db.execute(
                'UPDATE users SET password_hash=?, is_active=1, session_version=?, updated_at=? WHERE id=?',
                (generate_password_hash(new_password), new_sv, now, urow['id'])
            )
            security_logger.info(
                f"SUPER_ADMIN_RESET_EMP_PASSWORD emp_id={emp_id} user='{urow['username']}' by='{get_current_actor()}' ip='{get_client_ip()}'"
            )
            email_status = 'not_requested'
            if notify_email and emp_email:
                smtp_cfg = _load_smtp_config(db)
                if (smtp_cfg.get('smtp_host') or '').strip():
                    branding = _get_branding_settings(db)
                    app_name = branding.get('app_name') or 'IT Asset Manager'
                    origin = _get_portal_base_url().rstrip('/')
                    portal_url = f"{origin}/portal" if origin else "/portal"
                    subject = f"[{app_name}] Your Portal Password Was Updated"
                    text_body = (
                        f"Hello {emp_name},\n\n"
                        f"Your IT Administrator has reset your {app_name} Employee Portal password.\n"
                        f"Email / Username: {emp_email} / {urow['username']}\n"
                        f"Sign in here: {portal_url}\n"
                    )
                    threading.Thread(
                        target=lambda: _send_smtp_email_sync(smtp_cfg, emp_email, subject, text_body),
                        daemon=True
                    ).start()
                    email_status = 'queued'
                else:
                    email_status = 'smtp_not_configured'

            return jsonify(
                ok=True,
                mode='set',
                username=urow['username'],
                email=emp_email,
                account_created=created,
                email_status=email_status,
                message=f"Password updated for {emp_name} ({urow['username']}).",
            )

        # mode == 'link'
        tok = create_password_setup_token(int(urow['id']), int(urow.get('session_version') or 1), ttl_seconds=86400)
        origin = _get_portal_base_url().rstrip('/')
        reset_url = f"{origin}/set-password/{tok}" if origin else f"/set-password/{tok}"
        smtp_cfg = _load_smtp_config(db)
        if emp_email and (smtp_cfg.get('smtp_host') or '').strip():
            branding = _get_branding_settings(db)
            app_name = branding.get('app_name') or 'IT Asset Manager'
            subject = f"[{app_name}] Password Reset Link"
            text_body = (
                f"Hello {emp_name},\n\n"
                f"Your IT Administrator sent you a password reset link for {app_name}.\n"
                f"Username: {urow['username']}\nEmail: {emp_email}\n\n"
                f"Set your new password (valid 24 hours):\n{reset_url}\n"
            )
            safe_app_name = html_lib.escape(str(app_name))
            safe_emp_name = html_lib.escape(str(emp_name))
            safe_reset_url = html_lib.escape(str(reset_url), quote=True)
            html_body = (
                f"<div style='font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;'>"
                f"<h2>{safe_app_name} — Reset Password</h2>"
                f"<p>Hello <strong>{safe_emp_name}</strong>,</p>"
                f"<p><a href='{safe_reset_url}' style='display:inline-block;background:#2563EB;color:#FFF;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;'>Set New Password</a></p>"
                f"<p style='font-size:12px;color:#64748B;'>Or open: {safe_reset_url}</p></div>"
            )
            threading.Thread(
                target=lambda: _send_smtp_email_sync(smtp_cfg, emp_email, subject, text_body, html_body),
                daemon=True
            ).start()
            security_logger.info(
                f"SUPER_ADMIN_SENT_EMP_RESET_LINK emp_id={emp_id} user='{urow['username']}' to='{emp_email}' by='{get_current_actor()}' ip='{get_client_ip()}'"
            )
            return jsonify(
                ok=True, mode='link', email_status='queued', email=emp_email,
                username=urow['username'], reset_url=reset_url,
                message=f"Password reset link emailed to {emp_email}."
            )

        return jsonify(
            ok=True, mode='link',
            email_status='smtp_not_configured' if emp_email else 'no_email',
            email=emp_email, username=urow['username'], reset_url=reset_url,
            message=f"Reset link generated for {emp_name} ({urow['username']})."
        )


@app.get('/api/employees/template.csv')
@require_admin
def download_employee_template():
    csv_content = (
        "Employee ID,Name,Email ID,Phone,Designation,Department,Location,Joining Date,Status\n"
        "EMP-001,Kundan Kumar,kundan@company.com,+91-9876543210,IT Administrator,IT,HQ Office,2024-03-15,Active\n"
        "EMP-002,Pallavi Swaraj,pallavi@company.com,+91-9876501234,Software Engineer,Engineering,HQ Office,2024-07-01,Active\n"
    )
    return send_file(
        io.BytesIO(csv_content.encode('utf-8')),
        as_attachment=True,
        download_name='employee_list_template.csv',
        mimetype='text/csv'
    )

@app.post('/api/employees/upload')
@require_admin
def upload_employee_list():
    """
    Uploads and parses an employee roster (.csv, .xlsx, .pdf, or image),
    then inserts/updates employees in the directory and links matching assets.
    """
    if 'file' not in request.files:
        return jsonify(error='No employee list file provided'), 400
    f = request.files['file']
    if not f or not f.filename:
        return jsonify(error='No file selected'), 400
    raw_bytes = f.read()
    if not raw_bytes:
        return jsonify(error='Uploaded file is empty'), 400

    ocr_inst = None
    try:
        ocr_inst = get_ocr_engine()
    except Exception:
        pass

    try:
        parsed = ai.parse_employee_list_file(
            raw_bytes,
            filename=f.filename,
            mime_type=f.mimetype or '',
            ocr_engine=ocr_inst,
        )
    except ValueError as e:
        return jsonify(error=str(e)), 400

    items = parsed.get('employees') or []
    if not items:
        return jsonify(error='No employee records could be read from the uploaded file. Check columns like Name, Email ID, Designation, Department.'), 400

    want_stream = (request.form.get('stream') == '1') or ('application/x-ndjson' in (request.headers.get('Accept') or ''))

    def _run_employee_import():
        total_rows = len(items)
        now = datetime.now(UTC).isoformat()
        added = 0
        updated = 0
        skipped = 0
        yield {
            'type': 'progress',
            'phase': 'importing',
            'percent': 0,
            'processed_rows': 0,
            'total_rows': total_rows,
            'affected_rows': 0,
            'added': 0,
            'updated': 0,
            'skipped': 0,
        }
        emit_step = 1 if total_rows <= 150 else max(1, total_rows // 50)
        with connect() as db:
            for idx, item in enumerate(items, 1):
                emp = _build_employee_payload(item)
                if not emp['name'] or _employee_phone_error(emp['phone']):
                    skipped += 1
                else:
                    existing = None
                    if emp['email']:
                        existing = db.execute('SELECT * FROM employees WHERE LOWER(email)=LOWER(?) LIMIT 1', (emp['email'],)).fetchone()
                    if not existing and emp['employee_code']:
                        existing = db.execute('SELECT * FROM employees WHERE LOWER(employee_code)=LOWER(?) LIMIT 1', (emp['employee_code'],)).fetchone()
                    if not existing:
                        existing = db.execute('SELECT * FROM employees WHERE LOWER(name)=LOWER(?) LIMIT 1', (emp['name'],)).fetchone()

                    if existing:
                        emp_id = existing['id']
                        merged = {
                            'employee_code': emp['employee_code'] or existing.get('employee_code') or '',
                            'name': emp['name'] or existing.get('name') or '',
                            'email': emp['email'] or existing.get('email') or '',
                            'phone': emp['phone'] or existing.get('phone') or '',
                            'designation': emp['designation'] or existing.get('designation') or '',
                            'department': emp['department'] or existing.get('department') or '',
                            'location': emp['location'] or existing.get('location') or '',
                            'joining_date': emp['joining_date'] or existing.get('joining_date') or '',
                            'status': emp['status'] or existing.get('status') or 'Active',
                        }
                        db.execute(
                            '''UPDATE employees
                               SET employee_code=?, name=?, email=?, phone=?, designation=?, department=?, location=?, joining_date=?, status=?, updated_at=?
                               WHERE id=?''',
                            (
                                merged['employee_code'], merged['name'], merged['email'], merged['phone'],
                                merged['designation'], merged['department'], merged['location'],
                                merged['joining_date'], merged['status'], now, emp_id
                            )
                        )
                        updated += 1
                    else:
                        cur = db.execute(
                            '''INSERT INTO employees (employee_code, name, email, phone, designation, department, location, joining_date, status, notes, created_at, updated_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                            (
                                emp['employee_code'], emp['name'], emp['email'], emp['phone'],
                                emp['designation'], emp['department'], emp['location'],
                                emp['joining_date'], emp['status'], '', now, now
                            )
                        )
                        emp_id = cur.lastrowid
                        added += 1

                    # Retroactively link any asset already assigned to this employee's name
                    db.execute(
                        'UPDATE assets SET assigned_employee_id=? WHERE assigned_employee_id IS NULL AND LOWER(assigned_to)=LOWER(?)',
                        (emp_id, emp['name'])
                    )

                if idx == total_rows or idx % emit_step == 0:
                    yield {
                        'type': 'progress',
                        'phase': 'importing',
                        'percent': round((idx / total_rows) * 100),
                        'processed_rows': idx,
                        'total_rows': total_rows,
                        'affected_rows': added + updated,
                        'added': added,
                        'updated': updated,
                        'skipped': skipped,
                    }

        affected_rows = added + updated
        yield {
            'type': 'complete',
            'ok': True,
            'source': parsed.get('source', 'Employee Importer'),
            'parsed_count': total_rows,
            'total_rows': total_rows,
            'processed_rows': total_rows,
            'percent': 100,
            'affected_rows': affected_rows,
            'added': added,
            'updated': updated,
            'skipped': skipped,
            'message': f"Imported {added} new and updated {updated} existing employees ({affected_rows} rows affected) via {parsed.get('source', 'Parser')}"
        }

    if want_stream:
        return Response(
            stream_with_context((json.dumps(evt) + '\n') for evt in _run_employee_import()),
            mimetype='application/x-ndjson',
            headers={'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache'}
        )

    final_res = {}
    for evt in _run_employee_import():
        if evt.get('type') == 'complete':
            final_res = evt
    final_res.pop('type', None)
    return jsonify(final_res)

@app.post('/api/assets/<int:asset_id>/assign')
@require_admin
def assign_or_deassign_asset(asset_id):
    """
    Directly assigns an asset to an employee (or ad-hoc assignee) with assign_date,
    or deassigns it back to Available stock.
    """
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    data = request.get_json(silent=True) or {}
    action = str(data.get('action') or '').strip().lower()
    emp_id = ai.to_int(data.get('employee_id'), None)
    raw_name = clean(data.get('assigned_to', ''), 255)
    assign_date = ai.normalize_date_str(data.get('assigned_date', '')) or datetime.now(UTC).strftime('%Y-%m-%d')
    dept_override = clean(data.get('department', ''), 255)
    loc_override = clean(data.get('location', ''), 255)
    target_status = clean(data.get('status', ''), 50)

    is_deassign = (action == 'deassign' or bool(data.get('deassign'))) or (not emp_id and not raw_name)
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        old = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not old:
            return jsonify(error='Asset not found'), 404

        old_assigned = str(old.get('assigned_to') or '').strip()

        if is_deassign:
            new_status = target_status if target_status in VALID_STATUSES else 'Available'
            if new_status == 'Assigned':
                new_status = 'Available'
            db.execute(
                'UPDATE assets SET assigned_to=?, assigned_employee_id=NULL, assigned_date=?, status=?, handover_accepted_at=NULL, handover_accepted_by=NULL, handover_notes=NULL, updated_at=? WHERE id=?',
                ('', '', new_status, now, asset_id)
            )
            if old_assigned:
                log_asset_event(
                    db, asset_id, 'UNASSIGNED',
                    f"Device deassigned from {old_assigned}",
                    {
                        'previous_assigned_to': old_assigned,
                        'previous_assigned_date': old.get('assigned_date', ''),
                        'previous_department': old.get('department', ''),
                        'new_status': new_status,
                    },
                    asset_info=old
                )
            elif (old.get('status') or '') != new_status:
                log_asset_event(
                    db, asset_id, 'STATUS_CHANGE',
                    f"Status changed from {old.get('status') or 'Available'} to {new_status}",
                    {'from': old.get('status') or 'Available', 'to': new_status},
                    asset_info=old
                )
            row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
            asset_dict = serialize_asset(row)
            attach_employee_details(db, [asset_dict])
            notif = None
            if old_assigned or old.get('assigned_employee_id'):
                notif = _notify_employee_deassignment(
                    db,
                    emp_id=old.get('assigned_employee_id'),
                    assignee_name=old_assigned,
                    assets_list=[asset_dict],
                    new_status=new_status,
                    reason='deassigned',
                )
            return jsonify(ok=True, action='deassigned', asset=asset_dict, employee_notification=notif, message=f"Asset #{asset_id} deassigned")

        # Assign flow
        emp = _find_employee_row(db, emp_id=emp_id, identifier=raw_name)
        if emp_id and not emp:
            return jsonify(error='Selected employee not found'), 404

        new_assigned = emp['name'] if emp else raw_name
        linked_emp_id = emp['id'] if emp else None
        new_dept = dept_override or (emp.get('department') if emp else '') or old.get('department') or ''
        new_loc = loc_override or (emp.get('location') if emp else '') or old.get('location') or ''
        new_status = target_status if target_status in VALID_STATUSES else 'Assigned'

        db.execute(
            '''UPDATE assets
               SET assigned_to=?, assigned_employee_id=?, assigned_date=?, department=?, location=?, status=?,
                   handover_accepted_at=NULL, handover_accepted_by=NULL, handover_notes=NULL, updated_at=?
               WHERE id=?''',
            (new_assigned, linked_emp_id, assign_date, new_dept, new_loc, new_status, now, asset_id)
        )

        event_type = 'REASSIGNED' if (old_assigned and old_assigned.lower() != new_assigned.lower()) else 'ASSIGNED'
        title = (
            f"Device reassigned to {new_assigned} (previously {old_assigned})"
            if event_type == 'REASSIGNED'
            else f"Device assigned to {new_assigned}"
        )
        details = {
            'assigned_to': new_assigned,
            'assigned_date': assign_date,
            'department': new_dept,
            'location': new_loc,
        }
        if emp:
            if emp.get('email'):
                details['employee_email'] = emp['email']
            if emp.get('designation'):
                details['employee_designation'] = emp['designation']
        if event_type == 'REASSIGNED':
            details['previous_assigned_to'] = old_assigned
            details['previous_department'] = old.get('department', '')

        log_asset_event(db, asset_id, event_type, title, details, asset_info=old)
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        asset_dict = serialize_asset(row)
        attach_employee_details(db, [asset_dict])
        if old_assigned and old_assigned.lower() != new_assigned.lower():
            _notify_employee_deassignment(
                db,
                emp_id=old.get('assigned_employee_id'),
                assignee_name=old_assigned,
                assets_list=[asset_dict],
                new_status=new_status,
                reason='reassigned',
            )
        notif = _provision_and_notify_employee_assignment(
            db, emp_id=linked_emp_id, assignee_name=new_assigned, assets_list=[asset_dict]
        )
        return jsonify(ok=True, action='assigned', asset=asset_dict, employee_notification=notif, message=f"Asset #{asset_id} assigned to {new_assigned}")

# ==========================================
# Super Admin Excel Bulk Asset Import
# ==========================================

@app.get('/api/assets/import/template.xlsx')
@require_super_admin
def download_asset_import_template():
    """Generates a ready-to-fill .xlsx template for Category-Wise or All-Asset Auto-Categorized import."""
    mode = clean(request.args.get('mode', 'auto'), 20).lower()
    category = clean(request.args.get('category', ''), 60)
    resolved_cat = ai.normalize_asset_category(category) if (mode == 'category' and category) else 'Laptop'

    output = io.BytesIO()
    wb = xlsxwriter.Workbook(output, {'in_memory': True})
    hdr_fmt = wb.add_format({
        'bold': True, 'font_color': '#FFFFFF', 'bg_color': '#1E3A8A',
        'border': 1, 'align': 'center', 'valign': 'vcenter'
    })
    cell_fmt = wb.add_format({'border': 1, 'valign': 'vcenter'})

    headers = [
        'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Device Name',
        'CPU', 'RAM', 'Storage', 'OS Name', 'Assigned To', 'Employee Email',
        'Department', 'Location', 'Status', 'Purchase Date', 'Purchase Price',
        'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
    ]

    if mode == 'category':
        safe_tab = re.sub(r'[\[\]\*\?:/\\]', '-', resolved_cat)[:31] or 'Assets'
        ws = wb.add_worksheet(safe_tab)
        cat_l = resolved_cat.lower()
        if cat_l == 'monitor':
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Display Label',
                'Screen Size & Resolution', 'Panel Type & Refresh Rate', 'Ports & Connectivity',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-MON-1001', 'Monitor', 'Dell Inc.', 'UltraSharp U2723QE', 'DESK-MON-01',
                '27" 4K UHD (3840x2160)', 'IPS 60Hz', 'USB-C 90W, HDMI 2.1, DP',
                'Kundan Kumar', 'kundan@company.com', 'IT', 'HQ Office', 'Assigned',
                '2025-02-10', 38500, 'INR', 36, 'Dell Direct', 'INV-1001', 'Monitor category sample'
            ]
        elif cat_l in ('keyboard', 'mouse', 'other'):
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Asset Label',
                'Connection Type', 'Key / Sensor Spec', 'Compatibility & Power',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-PER-1001', resolved_cat, 'Logitech', 'MX Master 3S' if cat_l == 'mouse' else 'MX Mechanical', f'PER-{resolved_cat.upper()[:3]}-01',
                'Wireless 2.4GHz + Bluetooth', '8000 DPI Darkfield' if cat_l == 'mouse' else 'Tactile Quiet Switch', 'Windows/macOS USB-C Rechargeable',
                'Kundan Kumar', 'kundan@company.com', 'IT', 'HQ Office', 'Assigned',
                '2025-02-10', 8500, 'INR', 12, 'Logitech Store', 'INV-1002', f'{resolved_cat} sample row'
            ]
        elif cat_l in ('headphone', 'audio / conference'):
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Device Label',
                'Connectivity', 'Audio & Mic Features', 'Battery / Power', 'MAC Address',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-AUD-1001', resolved_cat, 'Avaya' if 'audio' in cat_l else 'Sony', 'Avaya B109' if 'audio' in cat_l else 'WH-1000XM5', 'CONF-AUD-01',
                'Bluetooth + USB-C', 'OmniSound Mic / ANC', '12h Battery / Charging Base', '',
                'Kundan Kumar', 'kundan@company.com', 'IT', 'HQ Office', 'Assigned',
                '2025-02-10', 14500, 'INR', 12, 'Avaya Partner', 'INV-1003', f'{resolved_cat} sample row'
            ]
        elif cat_l == 'printer':
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Printer Name',
                'Printer Type', 'Print Speed & Paper Size', 'Interface & Toner', 'IP Address', 'MAC Address',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-PRT-1001', 'Printer', 'HP', 'LaserJet Pro MFP M428fdw', 'FLOOR2-PRT-01',
                'Monochrome Laser MFP', '40 ppm, Auto Duplex A4', 'USB + Gigabit LAN + Wi-Fi, HP 58A', '192.168.1.210', 'AA:BB:CC:11:22:33',
                '', '', 'Operations', 'Floor 2', 'Available',
                '2025-02-10', 32000, 'INR', 12, 'HP Store', 'INV-1004', 'Printer category sample'
            ]
        elif cat_l == 'network':
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Hostname',
                'Ports & Interfaces', 'PoE Budget / Memory', 'Throughput / Speed', 'Firmware / Network OS', 'Management IP', 'MAC Address',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-NET-1001', 'Network', 'Cisco Systems', 'Catalyst 2960-X', 'CORE-SW-01',
                '24x 1G PoE+ + 4x 10G SFP+', '370W PoE+ / 512MB RAM', '176 Gbps Switching', 'Cisco IOS 15.2', '10.0.0.10', 'AA:BB:CC:44:55:66',
                '', '', 'Infrastructure', 'Server Room', 'Available',
                '2025-02-10', 65000, 'INR', 36, 'Cisco Partner', 'INV-1005', 'Network category sample'
            ]
        elif cat_l in ('phone', 'tablet'):
            cat_headers = [
                'Serial Number', 'Device Category', 'Manufacturer', 'Model', 'Device Name',
                'Chipset', 'RAM', 'Internal Storage', 'Mobile OS', 'IMEI / Wi-Fi IP', 'MAC Address',
                'Assigned To', 'Employee Email', 'Department', 'Location', 'Status',
                'Purchase Date', 'Purchase Price', 'Currency', 'Warranty Months', 'Vendor Name', 'Invoice Number', 'Notes'
            ]
            sample_row = [
                'SN-MOB-1001', resolved_cat, 'Apple', 'iPad Air M2' if cat_l == 'tablet' else 'iPhone 15 Pro', f'{resolved_cat.upper()}-01',
                'Apple M2' if cat_l == 'tablet' else 'Apple A17 Pro', '8 GB', '256 GB', 'iPadOS 18' if cat_l == 'tablet' else 'iOS 18', '', '',
                'Kundan Kumar', 'kundan@company.com', 'Sales', 'HQ Office', 'Assigned',
                '2025-02-10', 79000, 'INR', 12, 'Apple Authorized', 'INV-1006', f'{resolved_cat} sample row'
            ]
        else:
            cat_headers = headers
            sample_row = [
                'SN-CAT-1001', resolved_cat, 'Dell Inc.', f'Sample {resolved_cat} Model', f'OFFICE-{resolved_cat.upper()[:4]}-01',
                'Intel Core i5-1345U', '16 GB', '512 GB SSD', 'Windows 11 Pro', 'Kundan Kumar', 'kundan@company.com',
                'IT', 'HQ Office', 'Assigned', '2025-02-10', 55000, 'INR', 24, 'K-25 Computer Shoppee', 'INV-1001', 'Category-wise sample row'
            ]

        ws.write_row(0, 0, cat_headers, hdr_fmt)
        ws.write_row(1, 0, sample_row, cell_fmt)
        ws.set_column(0, len(cat_headers) - 1, 20)
        dl_name = f"asset_import_{re.sub(r'[^a-z0-9]+', '_', resolved_cat.lower()).strip('_')}.xlsx"
    else:
        ws = wb.add_worksheet('All Assets')
        ws.write_row(0, 0, headers, hdr_fmt)
        mixed_samples = [
            ['SN-ALL-101', '', 'Lenovo', 'ThinkPad T14 Gen 3', 'ENG-LAP-101',
             'Intel Core i7-1260P', '16 GB', '512 GB NVMe SSD', 'Ubuntu 24.04 LTS', '', '',
             'Engineering', 'HQ Office', 'Available', '2025-01-15', 82000, 'INR', 36, 'Lenovo Partner', 'INV-201', 'Blank Category -> Auto-Categorized as Laptop'],
            ['SN-ALL-102', '', 'Dell Inc.', 'UltraSharp U2723QE 27" Monitor', 'DES-MON-102',
             '', '', '', '', 'Kundan Kumar', 'kundan@company.com',
             'IT', 'HQ Office', 'Assigned', '2025-03-01', 38500, 'INR', 36, 'Dell Direct', 'INV-202', 'Blank Category -> Auto-Categorized as Monitor'],
            ['SN-ALL-103', '', 'Cisco Systems', 'Catalyst 2960-X 24-Port Switch', 'CORE-SW-01',
             '', '', '', '', '', '',
             'Infrastructure', 'Server Room', 'Available', '2024-11-20', 65000, 'INR', 36, 'NetGear India', 'INV-203', 'Blank Category -> Auto-Categorized as Network'],
            ['SN-ALL-104', 'Printer', 'HP', 'LaserJet Pro MFP M428fdw', 'OFFICE-PRT-01',
             '', '', '', '', '', '',
             'Operations', 'Floor 2', 'Available', '2025-02-05', 32000, 'INR', 12, 'HP Store', 'INV-204', 'Explicit Category Column'],
        ]
        for r_idx, row in enumerate(mixed_samples, 1):
            ws.write_row(r_idx, 0, row, cell_fmt)
        ws.set_column(0, len(headers) - 1, 20)
        dl_name = 'asset_import_all_auto_categorize.xlsx'

    wb.close()
    output.seek(0)
    return send_file(
        output,
        as_attachment=True,
        download_name=dl_name,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    )

@app.post('/api/assets/import/upload')
@require_super_admin
def upload_assets_excel():
    """
    Super Admin Only: Bulk imports assets from Excel (.xlsx / SpreadsheetML .xls) or CSV
    either strictly into a chosen category ('category') or across all assets with automatic
    category detection ('auto').
    """
    if 'file' not in request.files:
        return jsonify(error='No Excel or CSV asset file provided'), 400
    f = request.files['file']
    if not f or not f.filename:
        return jsonify(error='No file selected'), 400
    raw_bytes = f.read()
    if not raw_bytes:
        return jsonify(error='Uploaded file is empty'), 400

    upload_mode = clean(request.form.get('upload_mode', 'auto'), 20).lower()
    target_category = clean(request.form.get('target_category', ''), 100)
    duplicate_mode = clean(request.form.get('duplicate_mode', 'skip'), 20).lower()
    if duplicate_mode not in ('skip', 'update'):
        duplicate_mode = 'skip'
    sort_order = clean(request.form.get('sort_order', 'asc'), 20).lower()
    if sort_order not in ('asc', 'desc', 'file'):
        sort_order = 'asc'

    try:
        parsed = ai.parse_asset_excel_file(
            raw_bytes,
            filename=f.filename,
            mime_type=f.mimetype or '',
            upload_mode=upload_mode,
            target_category=target_category,
            sort_order=sort_order,
        )
    except ValueError as e:
        return jsonify(error=str(e)), 400

    items = parsed.get('assets') or []
    if not items:
        return jsonify(error='No valid asset rows could be parsed from the spreadsheet. Ensure columns like Serial Number, Manufacturer, or Model exist.'), 400

    want_stream = (request.form.get('stream') == '1') or ('application/x-ndjson' in (request.headers.get('Accept') or ''))

    def _run_asset_import():
        total_rows = len(items)
        now = datetime.now(UTC).isoformat()
        added = 0
        updated = 0
        skipped = 0
        existing_assets = []
        errors = []
        emit_step = 1 if total_rows <= 150 else max(1, total_rows // 50)

        yield {
            'type': 'progress',
            'phase': 'importing',
            'percent': 0,
            'processed_rows': 0,
            'total_rows': total_rows,
            'affected_rows': 0,
            'added': 0,
            'updated': 0,
            'skipped': 0,
            'existing_count': 0,
        }

        with connect() as db:
            for idx, item in enumerate(items, 1):
                try:
                    if not item.get('serial_number') and not item.get('barcode'):
                        gen_sn = f"IMP-{uuid.uuid4().hex[:8].upper()}"
                        item['serial_number'] = gen_sn
                        item['barcode'] = gen_sn

                    values = prepare_asset_values(item, default_status=item.get('status') or 'Available')
                    if not values['serial_number']:
                        skipped += 1
                    else:
                        # Match employee by email or assignee name
                        emp_ident = item.get('assigned_email') or values.get('assigned_to') or ''
                        if emp_ident:
                            emp_row = _find_employee_row(db, identifier=emp_ident)
                            if emp_row:
                                values['assigned_employee_id'] = emp_row['id']
                                if not values.get('assigned_to'):
                                    values['assigned_to'] = emp_row['name']
                        resolve_employee_link(db, values)

                        existing = db.execute(
                            '''SELECT * FROM assets
                               WHERE LOWER(TRIM(serial_number))=LOWER(?)
                                  OR (barcode != "" AND LOWER(TRIM(barcode))=LOWER(?))
                               LIMIT 1''',
                            (values['serial_number'], values['barcode'])
                        ).fetchone()
                        matched_by = 'Serial / Barcode'
                        if not existing and values.get('mac_address'):
                            existing = db.execute(
                                'SELECT * FROM assets WHERE mac_address != "" AND LOWER(TRIM(mac_address))=LOWER(?) LIMIT 1',
                                (values['mac_address'],)
                            ).fetchone()
                            if existing:
                                matched_by = 'MAC Address'

                        if existing:
                            if duplicate_mode != 'update':
                                skipped += 1
                                ex_label = f"{existing.get('manufacturer') or ''} {existing.get('model') or ''}".strip() or existing.get('device_name') or existing.get('serial_number')
                                existing_assets.append({
                                    'row_number': idx,
                                    'existing_id': existing['id'],
                                    'matched_by': matched_by,
                                    'serial_number': existing.get('serial_number') or existing.get('barcode') or values['serial_number'],
                                    'uploaded_serial': values['serial_number'],
                                    'device_label': ex_label,
                                    'asset_type': existing.get('asset_type') or 'Laptop',
                                    'status': existing.get('status') or 'Available',
                                    'assigned_to': existing.get('assigned_to') or 'Unassigned',
                                    'reason': f"Already exists as Asset #{existing['id']} ({matched_by}) — not modified",
                                })
                            else:
                                asset_id = existing['id']
                                merged = dict(existing)
                                for fld in FIELDS:
                                    new_v = values.get(fld)
                                    if fld == 'asset_type' and new_v:
                                        merged[fld] = new_v
                                    elif fld == 'assigned_employee_id':
                                        if new_v is not None:
                                            merged[fld] = new_v
                                    elif fld in ('purchase_price', 'salvage_value', 'useful_life_years', 'warranty_months'):
                                        if new_v is not None:
                                            merged[fld] = new_v
                                    elif new_v not in (None, ''):
                                        merged[fld] = new_v

                                set_clause = ','.join(f"{fld}=?" for fld in FIELDS) + ',updated_at=?'
                                db.execute(
                                    f'UPDATE assets SET {set_clause} WHERE id=?',
                                    [merged[fld] for fld in FIELDS] + [now, asset_id]
                                )
                                log_asset_event(
                                    db, asset_id, 'MODIFIED',
                                    f"Asset updated via Excel Import ({values['asset_type']})",
                                    {
                                        'import_mode': parsed['upload_mode'],
                                        'category': values['asset_type'],
                                        'category_reason': item.get('category_reason', ''),
                                        'sheet': item.get('sheet_name', ''),
                                    },
                                    asset_info=merged
                                )
                                updated += 1
                        else:
                            created_val = clean(item.get('discovered_at') or item.get('created_at'), 100) or now
                            cols = ','.join(FIELDS) + ',created_at,updated_at'
                            placeholders = ','.join(['?'] * (len(FIELDS) + 2))
                            cur = db.execute(
                                f'INSERT INTO assets ({cols}) VALUES ({placeholders})',
                                [values[fld] for fld in FIELDS] + [created_val, now]
                            )
                            new_id = cur.lastrowid
                            dev_title = f"{values.get('manufacturer', '')} {values.get('model', '')}".strip() or values['serial_number']
                            log_asset_event(
                                db, new_id, 'REGISTERED',
                                f"Asset imported via Excel: {dev_title}",
                                {
                                    'import_mode': parsed['upload_mode'],
                                    'category': values['asset_type'],
                                    'category_reason': item.get('category_reason', ''),
                                    'sheet': item.get('sheet_name', ''),
                                    'status': values.get('status'),
                                    'assigned_to': values.get('assigned_to'),
                                },
                                asset_info=values
                            )
                            added += 1
                except Exception as row_err:
                    skipped += 1
                    logger.warning(f"Import row {idx} skipped: {row_err}")
                    if len(errors) < 5:
                        errors.append(f"Row {idx} ({clean(item.get('serial_number') or item.get('model') or 'item', 40)}): Invalid or conflicting record")

                if idx == total_rows or idx % emit_step == 0:
                    yield {
                        'type': 'progress',
                        'phase': 'importing',
                        'percent': round((idx / total_rows) * 100),
                        'processed_rows': idx,
                        'total_rows': total_rows,
                        'affected_rows': added + updated,
                        'added': added,
                        'updated': updated,
                        'skipped': skipped,
                        'existing_count': len(existing_assets),
                    }

            if added > 0:
                resequence_asset_ids(db)

        ex_count = len(existing_assets)
        affected_rows = added + updated
        if added == 0 and updated == 0 and ex_count > 0:
            summary_msg = f"No changes made ({affected_rows} rows affected): {ex_count} uploaded asset{'s' if ex_count != 1 else ''} already exist in the database and were NOT modified."
        elif ex_count > 0:
            summary_msg = f"Import complete ({affected_rows} rows affected): {added} new added, {updated} updated, {ex_count} already exist (not modified)."
        else:
            summary_msg = f"Excel import complete ({affected_rows} rows affected): {added} added, {updated} updated, {skipped} skipped across {len(parsed.get('category_counts', {}))} categor{'y' if len(parsed.get('category_counts', {})) == 1 else 'ies'}."

        yield {
            'type': 'complete',
            'ok': True,
            'source': parsed.get('source', 'Excel Importer'),
            'upload_mode': parsed.get('upload_mode'),
            'sort_order': parsed.get('sort_order', sort_order),
            'target_category': parsed.get('target_category', ''),
            'sheets_processed': parsed.get('sheets_processed', []),
            'total_processed': total_rows,
            'total_rows': total_rows,
            'processed_rows': total_rows,
            'percent': 100,
            'affected_rows': affected_rows,
            'added': added,
            'updated': updated,
            'skipped': skipped,
            'existing_count': ex_count,
            'existing_assets': existing_assets,
            'category_counts': parsed.get('category_counts', {}),
            'errors': errors,
            'message': summary_msg,
        }

    if want_stream:
        return Response(
            stream_with_context((json.dumps(evt) + '\n') for evt in _run_asset_import()),
            mimetype='application/x-ndjson',
            headers={'X-Accel-Buffering': 'no', 'Cache-Control': 'no-cache'}
        )

    final_res = {}
    for evt in _run_asset_import():
        if evt.get('type') == 'complete':
            final_res = evt
    final_res.pop('type', None)
    return jsonify(final_res)

# ==========================================
# Auth Context & Super Admin User Management
# ==========================================

def _serialize_user_record(row, db=None, emp_by_id=None, emp_by_email=None, asset_rows_cache=None):
    u = {
        'id': row['id'],
        'username': row['username'],
        'full_name': row.get('full_name') or '',
        'email': row.get('email') or '',
        'role': row['role'] if row.get('role') in VALID_ROLES else 'user',
        'employee_id': row.get('employee_id'),
        'is_active': bool(row.get('is_active', 1)),
        'mfa_enabled': bool(row.get('mfa_enabled', 0)),
        'last_login_at': row.get('last_login_at') or '',
        'created_at': row.get('created_at') or '',
        'updated_at': row.get('updated_at') or '',
        'employee_code': '',
        'employee_name': '',
        'designation': '',
        'department': '',
        'assigned_assets_count': 0,
    }
    if emp_by_id is not None and asset_rows_cache is not None:
        emp = emp_by_id.get(int(u['employee_id'])) if u['employee_id'] else None
        if emp:
            u['employee_code'] = emp.get('employee_code') or ''
            u['employee_name'] = emp.get('name') or ''
            u['designation'] = emp.get('designation') or ''
            u['department'] = emp.get('department') or ''
            if not u['email'] and emp.get('email'):
                u['email'] = emp['email']
        if u['role'] in ('admin', 'super_admin'):
            u['assigned_assets_count'] = None
        else:
            match_eids = set()
            match_names = set()
            if emp:
                match_eids.add(int(emp['id']))
                if emp.get('name'):
                    match_names.add(str(emp['name']).strip().lower())
            elif u['employee_id']:
                match_eids.add(int(u['employee_id']))
            if u['email'] and emp_by_email:
                for er in emp_by_email.get(u['email'].strip().lower(), ()):
                    match_eids.add(int(er['id']))
                    if er.get('name'):
                        match_names.add(str(er['name']).strip().lower())
            for cand in (u['full_name'], u['username']):
                if cand and cand.strip():
                    match_names.add(cand.strip().lower())
            u['assigned_assets_count'] = sum(
                1 for a_eid, a_name in asset_rows_cache
                if (a_eid is not None and a_eid in match_eids) or (a_name and a_name in match_names)
            )
        return u

    if db is not None:
        if u['employee_id']:
            emp = db.execute(
                'SELECT id, employee_code, name, email, designation, department FROM employees WHERE id=?',
                (u['employee_id'],)
            ).fetchone()
            if emp:
                u['employee_code'] = emp.get('employee_code') or ''
                u['employee_name'] = emp.get('name') or ''
                u['designation'] = emp.get('designation') or ''
                u['department'] = emp.get('department') or ''
                if not u['email'] and emp.get('email'):
                    u['email'] = emp['email']
        if u['role'] in ('admin', 'super_admin'):
            u['assigned_assets_count'] = None
        else:
            scope_sql, scope_params = build_user_scope_sql(db, u)
            u['assigned_assets_count'] = db.execute(
                f'SELECT COUNT(*) FROM assets WHERE 1=1{scope_sql}',
                scope_params
            ).fetchone()[0]
    return u

@app.get('/api/auth/me')
@protected
def get_auth_me():
    ctx = get_current_user_context()
    return jsonify(ok=True, user=serialize_user_context(ctx))

@app.post('/api/auth/change-password')
@protected
def change_own_password():
    ctx = get_current_user_context()
    if not ctx or not ctx.get('id'):
        return jsonify(error='Password change requires a database-backed user session'), 400
    data = request.get_json(silent=True) or {}
    current_pwd = str(data.get('current_password') or '')
    new_pwd = str(data.get('new_password') or '').strip()
    pw_err = validate_password_strength(new_pwd)
    if pw_err:
        return jsonify(error=pw_err), 400

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        row = db.execute('SELECT * FROM users WHERE id=?', (ctx['id'],)).fetchone()
        if not row or not check_password_hash(row['password_hash'], current_pwd.strip()):
            security_logger.warning(f"PASSWORD_CHANGE_FAILED user='{ctx.get('username')}' ip='{get_client_ip()}'")
            return jsonify(error='Current password is incorrect'), 401
        if check_password_hash(row['password_hash'], new_pwd):
            return jsonify(error='New password must differ from current password'), 400
        new_ver = int(row.get('session_version') or 1) + 1
        db.execute(
            'UPDATE users SET password_hash=?, session_version=?, updated_at=? WHERE id=?',
            (generate_password_hash(new_pwd), new_ver, now, ctx['id'])
        )
    session['session_version'] = new_ver
    security_logger.info(f"PASSWORD_CHANGED user='{ctx.get('username')}' ip='{get_client_ip()}'")
    return jsonify(ok=True, message='Password updated and all other sessions invalidated')

@app.post('/api/auth/logout-all')
@protected
def logout_all_sessions():
    ctx = get_current_user_context()
    if ctx and ctx.get('id'):
        with connect() as db:
            db.execute('UPDATE users SET session_version=COALESCE(session_version, 1)+1, updated_at=? WHERE id=?', (datetime.now(UTC).isoformat(), ctx['id']))
    security_logger.info(f"LOGOUT_ALL_SESSIONS user='{ctx.get('username') if ctx else 'unknown'}' ip='{get_client_ip()}'")
    session.clear()
    return jsonify(ok=True, redirect='/login', message='All active sessions have been signed out')

@app.get('/api/auth/mfa/status')
@protected
def get_mfa_status():
    ctx = get_current_user_context()
    return jsonify(ok=True, mfa_enabled=bool(ctx and ctx.get('mfa_enabled')))

@app.post('/api/auth/mfa/setup')
@protected
def setup_mfa():
    ctx = get_current_user_context()
    if not ctx or not ctx.get('id'):
        return jsonify(error='MFA setup requires a database user account'), 400
    secret = _generate_totp_secret()
    session['_pending_mfa_setup_secret'] = secret
    acct_label = urllib.parse.quote(f"ITAssetManager:{ctx['username']}")
    issuer = urllib.parse.quote('ITAssetManager')
    otpauth_uri = f"otpauth://totp/{acct_label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    qr_data_uri = _build_totp_qr_data_uri(otpauth_uri)
    security_logger.info(f"MFA_SETUP_INITIATED user='{ctx['username']}' ip='{get_client_ip()}'")
    return jsonify(ok=True, secret=secret, otpauth_uri=otpauth_uri, qr_data_uri=qr_data_uri)

@app.post('/api/auth/mfa/enable')
@protected
def enable_mfa():
    ctx = get_current_user_context()
    if not ctx or not ctx.get('id'):
        return jsonify(error='MFA requires a database user account'), 400
    data = request.get_json(silent=True) or {}
    code = str(data.get('code') or '').strip()
    pwd = str(data.get('password') or '').strip()
    secret = session.get('_pending_mfa_setup_secret') or ''
    if not secret:
        return jsonify(error='No pending MFA setup found. Click Setup 2FA first.'), 400
    ok_totp, used_step = _verify_totp_with_replay_guard(secret, code)
    if not ok_totp:
        return jsonify(error='Invalid 6-digit authenticator code. Verify device time sync and retry.'), 400

    enc_secret = _encrypt_secret(secret)
    with connect() as db:
        row = db.execute('SELECT * FROM users WHERE id=?', (ctx['id'],)).fetchone()
        if not row or not check_password_hash(row['password_hash'], pwd):
            return jsonify(error='Current password verification failed'), 401
        new_ver = int(row.get('session_version') or 1) + 1
        db.execute(
            'UPDATE users SET mfa_secret=?, mfa_enabled=1, last_totp_step=?, session_version=?, updated_at=? WHERE id=?',
            (enc_secret, int(used_step) if used_step is not None else None, new_ver, datetime.now(UTC).isoformat(), ctx['id'])
        )
    session.pop('_pending_mfa_setup_secret', None)
    session['session_version'] = new_ver
    security_logger.info(f"MFA_ENABLED user='{ctx['username']}' ip='{get_client_ip()}'")
    return jsonify(ok=True, mfa_enabled=True, message='Two-Factor Authentication (TOTP) enabled')

@app.post('/api/auth/mfa/disable')
@protected
def disable_mfa():
    ctx = get_current_user_context()
    if not ctx or not ctx.get('id'):
        return jsonify(error='MFA requires a database user account'), 400
    data = request.get_json(silent=True) or {}
    pwd = str(data.get('password') or '').strip()
    code = str(data.get('code') or '').strip()
    with connect() as db:
        row = db.execute('SELECT * FROM users WHERE id=?', (ctx['id'],)).fetchone()
        if not row or not check_password_hash(row['password_hash'], pwd):
            return jsonify(error='Current password is incorrect'), 401
        if row.get('mfa_enabled') and row.get('mfa_secret') and not _verify_totp_code(row['mfa_secret'], code):
            return jsonify(error='Valid 6-digit authenticator code required to disable MFA'), 401
        new_ver = int(row.get('session_version') or 1) + 1
        db.execute(
            'UPDATE users SET mfa_secret=NULL, mfa_enabled=0, last_totp_step=NULL, session_version=?, updated_at=? WHERE id=?',
            (new_ver, datetime.now(UTC).isoformat(), ctx['id'])
        )
    session['session_version'] = new_ver
    security_logger.info(f"MFA_DISABLED user='{ctx['username']}' ip='{get_client_ip()}'")
    return jsonify(ok=True, mfa_enabled=False, message='Two-Factor Authentication disabled')

@app.get('/api/users')
@require_super_admin
def list_users():
    q = clean(request.args.get('q', ''), 100).lower()
    role_filter = clean(request.args.get('role', ''), 50)
    with connect() as db:
        rows = db.execute('SELECT * FROM users ORDER BY CASE role WHEN "super_admin" THEN 0 WHEN "admin" THEN 1 ELSE 2 END, username ASC').fetchall()
        emp_rows = db.execute(
            'SELECT id, employee_code, name, email, designation, department, location FROM employees ORDER BY name ASC'
        ).fetchall()
        emp_by_id = {int(e['id']): e for e in emp_rows}
        emp_by_email = defaultdict(list)
        for e in emp_rows:
            if e.get('email'):
                emp_by_email[str(e['email']).strip().lower()].append(e)
        asset_pairs_raw = db.execute(
            "SELECT assigned_employee_id, LOWER(TRIM(assigned_to)) AS assign_key FROM assets WHERE assigned_employee_id IS NOT NULL OR (assigned_to IS NOT NULL AND TRIM(assigned_to) != '')"
        ).fetchall()
        asset_rows_cache = [
            (int(ar['assigned_employee_id']) if ar.get('assigned_employee_id') is not None else None, ar.get('assign_key') or '')
            for ar in asset_pairs_raw
        ]
        users = []
        for r in rows:
            ur = _serialize_user_record(r, emp_by_id=emp_by_id, emp_by_email=emp_by_email, asset_rows_cache=asset_rows_cache)
            if role_filter and role_filter != 'all' and ur['role'] != role_filter:
                continue
            if q:
                hay = ' '.join([
                    ur['username'], ur['full_name'], ur['email'],
                    ur['role'], ur['employee_name'], ur['department'], ur['designation']
                ]).lower()
                if q not in hay:
                    continue
            users.append(ur)
    return jsonify(ok=True, users=users, employees=[dict(e) for e in emp_rows])

@app.post('/api/users')
@require_super_admin
def create_user():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    username = clean(data.get('username', ''), 120)
    password = str(data.get('password') or '').strip()
    role = clean(data.get('role', 'user'), 32).lower()
    full_name = clean(data.get('full_name', ''), 255)
    email = clean(data.get('email', ''), 255)
    emp_id = ai.to_int(data.get('employee_id'), None)
    is_active = 1 if data.get('is_active', True) else 0

    if not username or len(username) < 2:
        return jsonify(error='Username is required (at least 2 characters)'), 400
    if not re.match(r'^[A-Za-z0-9._@-]+$', username):
        return jsonify(error='Username may only contain letters, numbers, dots, underscores, @, or hyphens'), 400
    pw_err = validate_password_strength(password)
    if pw_err:
        return jsonify(error=pw_err), 400
    if role not in VALID_ROLES:
        return jsonify(error=f"Invalid role '{role}'. Allowed: {', '.join(VALID_ROLES)}"), 400

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        dup = db.execute('SELECT id FROM users WHERE LOWER(username)=LOWER(?)', (username,)).fetchone()
        if dup:
            return jsonify(error=f"Username '{username}' already exists"), 409
        if email:
            dup_email = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?)', (email,)).fetchone()
            if dup_email:
                return jsonify(error=f"Email '{email}' is already linked to another user"), 409

        emp = None
        if emp_id:
            emp = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
            if not emp:
                return jsonify(error='Linked employee not found'), 404
        else:
            emp = _find_employee_row(db, identifier=email or full_name)
            if emp:
                emp_id = emp['id']

        if emp:
            if not full_name:
                full_name = emp.get('name') or ''
            if not email:
                email = emp.get('email') or ''

        cur = db.execute(
            '''INSERT INTO users (username, full_name, email, password_hash, role, employee_id, is_active, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (username, full_name or username, email, generate_password_hash(password), role, emp_id, is_active, now, now)
        )
        new_id = cur.lastrowid
        row = db.execute('SELECT * FROM users WHERE id=?', (new_id,)).fetchone()
        user_obj = _serialize_user_record(row, db)
    security_logger.info(f"USER_CREATED target='{username}' role='{role}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, id=new_id, user=user_obj, message=f"User '{username}' ({role}) created"), 201

@app.put('/api/users/<int:user_id>')
@require_super_admin
def update_user(user_id):
    if user_id <= 0:
        return jsonify(error='User not found'), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error='Invalid JSON payload; object expected'), 400

    ctx = get_current_user_context()
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        old = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if not old:
            return jsonify(error='User not found'), 404

        username = clean(data.get('username', old['username']), 120) or old['username']
        if not re.match(r'^[A-Za-z0-9._@-]+$', username):
            return jsonify(error='Username may only contain letters, numbers, dots, underscores, @, or hyphens'), 400

        dup = db.execute('SELECT id FROM users WHERE LOWER(username)=LOWER(?) AND id != ?', (username, user_id)).fetchone()
        if dup:
            return jsonify(error=f"Username '{username}' already exists"), 409

        role = clean(data.get('role', old['role']), 32).lower()
        if role not in VALID_ROLES:
            return jsonify(error=f"Invalid role '{role}'. Allowed: {', '.join(VALID_ROLES)}"), 400

        is_active = 1 if data.get('is_active', bool(old.get('is_active', 1))) else 0
        if ctx and ctx.get('id') == user_id and (role != 'super_admin' or not is_active):
            return jsonify(error='You cannot demote or deactivate your own active Super Admin account'), 400

        if old['role'] == 'super_admin' and (role != 'super_admin' or not is_active):
            other_sa = db.execute(
                'SELECT COUNT(*) FROM users WHERE role="super_admin" AND is_active=1 AND id != ?',
                (user_id,)
            ).fetchone()[0]
            if other_sa == 0:
                return jsonify(error='At least one active Super Admin must remain in the system'), 400

        full_name = clean(data.get('full_name', old.get('full_name') or ''), 255)
        email = clean(data.get('email', old.get('email') or ''), 255)
        if email:
            dup_email = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (email, user_id)).fetchone()
            if dup_email:
                return jsonify(error=f"Email '{email}' is already linked to another user"), 409

        emp_id = ai.to_int(data.get('employee_id'), None) if 'employee_id' in data else old.get('employee_id')
        if emp_id:
            emp = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
            if not emp:
                return jsonify(error='Linked employee not found'), 404
            if not full_name:
                full_name = emp.get('name') or ''
            if not email:
                email = emp.get('email') or ''

        pw_hash = old['password_hash']
        new_password = str(data.get('password') or '').strip()
        bump_sess = (role != old['role']) or (is_active != bool(old.get('is_active', 1))) or (username != old['username'])
        if new_password:
            pw_err = validate_password_strength(new_password)
            if pw_err:
                return jsonify(error=pw_err), 400
            pw_hash = generate_password_hash(new_password)
            bump_sess = True

        new_ver = int(old.get('session_version') or 1) + (1 if bump_sess else 0)
        db.execute(
            '''UPDATE users
               SET username=?, full_name=?, email=?, password_hash=?, role=?, employee_id=?, is_active=?, session_version=?, updated_at=?
               WHERE id=?''',
            (username, full_name or username, email, pw_hash, role, emp_id, is_active, new_ver, now, user_id)
        )
        if ctx and ctx.get('id') == user_id:
            session['session_version'] = new_ver
        row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        user_obj = _serialize_user_record(row, db)
    security_logger.info(f"USER_UPDATED target='{username}' role='{role}' active={bool(is_active)} pw_reset={bool(new_password)} by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, user=user_obj, message=f"User '{username}' updated")

@app.post('/api/users/<int:user_id>/send-reset-link')
@require_super_admin
def send_user_password_reset_link(user_id):
    """Generates a single-use password reset/setup link for a user and emails it via SMTP if configured."""
    if user_id <= 0:
        return jsonify(error='User not found'), 404
    with connect() as db:
        urow = db.execute(
            '''SELECT u.*, e.email AS emp_email, e.name AS emp_name
               FROM users u LEFT JOIN employees e ON e.id = u.employee_id
               WHERE u.id=? LIMIT 1''',
            (user_id,)
        ).fetchone()
        if not urow:
            return jsonify(error='User not found'), 404
        if not urow.get('is_active', 1):
            return jsonify(error='User account is disabled'), 400
        tok = create_password_setup_token(int(urow['id']), int(urow.get('session_version') or 1), ttl_seconds=86400)
        origin = _get_portal_base_url().rstrip('/')
        reset_url = f"{origin}/set-password/{tok}" if origin else f"/set-password/{tok}"
        emp_mail_clean = (urow.get('emp_email') or '').strip()
        usr_mail_clean = (urow.get('email') or '').strip()
        target_email = (emp_mail_clean or usr_mail_clean).strip()
        if emp_mail_clean and emp_mail_clean.lower() != usr_mail_clean.lower():
            conflict = db.execute('SELECT id FROM users WHERE LOWER(email)=LOWER(?) AND id != ?', (emp_mail_clean, urow['id'])).fetchone()
            if not conflict:
                db.execute('UPDATE users SET email=?, updated_at=? WHERE id=?', (emp_mail_clean, datetime.now(UTC).isoformat(), urow['id']))
        smtp_cfg = _load_smtp_config(db)
        if target_email and (smtp_cfg.get('smtp_host') or '').strip():
            branding = _get_branding_settings(db)
            app_name = branding.get('app_name') or 'IT Asset Manager'
            display_name = urow.get('full_name') or urow.get('emp_name') or urow['username']
            subject = f"[{app_name}] Password Reset Link"
            text_body = (
                f"Hello {display_name},\n\n"
                f"An administrator sent you a password reset link for {app_name}.\n"
                f"Username: {urow['username']}\nEmail: {target_email}\n\n"
                f"Set your new password (valid 24 hours):\n{reset_url}\n"
            )
            safe_app_name = html_lib.escape(str(app_name))
            safe_display_name = html_lib.escape(str(display_name))
            safe_reset_url = html_lib.escape(str(reset_url), quote=True)
            html_body = (
                f"<div style='font-family:Inter,Arial,sans-serif;max-width:560px;margin:0 auto;'>"
                f"<h2>{safe_app_name} — Reset Password</h2>"
                f"<p>Hello <strong>{safe_display_name}</strong>,</p>"
                f"<p><a href='{safe_reset_url}' style='display:inline-block;background:#2563EB;color:#FFF;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;'>Set New Password</a></p>"
                f"<p style='font-size:12px;color:#64748B;'>Or open: {safe_reset_url}</p></div>"
            )
            threading.Thread(
                target=lambda: _send_smtp_email_sync(smtp_cfg, target_email, subject, text_body, html_body),
                daemon=True
            ).start()
            security_logger.info(f"ADMIN_SENT_RESET_LINK target='{urow['username']}' by='{get_current_actor()}' ip='{get_client_ip()}'")
            return jsonify(ok=True, email_status='queued', email_to=target_email, reset_url=reset_url, message=f"Password reset email sent to {target_email}")

        return jsonify(
            ok=True,
            email_status='smtp_not_configured' if target_email else 'no_email',
            email_to=target_email,
            reset_url=reset_url,
            message="Reset link generated (SMTP not configured or user has no email — link ready to copy).",
        )


@app.delete('/api/users/<int:user_id>')
@require_super_admin
def delete_user(user_id):
    if user_id <= 0:
        return jsonify(error='User not found'), 404
    ctx = get_current_user_context()
    if ctx and ctx.get('id') == user_id:
        return jsonify(error='You cannot delete your own active Super Admin account'), 400

    with connect() as db:
        old = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if not old:
            return jsonify(error='User not found'), 404
        if old.get('role') == 'super_admin' and old.get('is_active', 1):
            other_sa = db.execute(
                'SELECT COUNT(*) FROM users WHERE role="super_admin" AND is_active=1 AND id != ?',
                (user_id,)
            ).fetchone()[0]
            if other_sa == 0:
                return jsonify(error='Cannot delete the last active Super Admin account'), 400
        db.execute('DELETE FROM users WHERE id=?', (user_id,))
    security_logger.info(f"USER_DELETED target='{old['username']}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, message=f"User '{old['username']}' deleted")


# ==============================================================================
# ENTERPRISE ITAM MODULES:
#   1) QR Asset Labels          2) Digital Handover & PDF Certificates
#   3) Maintenance & Repairs    4) Warranty / EOL / Stale Alerts + Dispatch
#   5) Software Licenses        6) Bulk Actions
#   7) Backup & Restore + Daily Scheduler
#   9) Employee Offboarding & Clearance PDF
# ==============================================================================

import html as _html_mod
import smtplib
import socket
import zipfile
from email.message import EmailMessage


def _get_system_setting(db, key: str, default=None):
    row = db.execute('SELECT setting_value FROM system_settings WHERE setting_key=?', (key,)).fetchone()
    if not row or not row.get('setting_value'):
        return default
    try:
        return json.loads(row['setting_value'])
    except Exception:
        return default


def _set_system_setting(db, key: str, value):
    now = datetime.now(UTC).isoformat()
    payload = json.dumps(value)
    existing = db.execute('SELECT setting_key FROM system_settings WHERE setting_key=?', (key,)).fetchone()
    if existing:
        db.execute('UPDATE system_settings SET setting_value=?, updated_at=? WHERE setting_key=?', (payload, now, key))
    else:
        db.execute('INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES (?, ?, ?)', (key, payload, now))


def _generate_qr_svg(payload_text: str) -> str:
    text = str(payload_text or 'ASSET').strip() or 'ASSET'
    bc = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    svg = zxingcpp.write_barcode_to_svg(bc, scale=2, add_quiet_zones=True)
    svg = re.sub(r'<\?xml[^>]*\?>\s*', '', svg)
    svg = re.sub(r'<!DOCTYPE[^>]*>\s*', '', svg)
    return svg.strip()


def _pdf_escape(text: str) -> str:
    s = str(text or '').encode('latin-1', 'replace').decode('latin-1')
    return s.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')


def _build_certificate_pdf(title: str, subtitle: str, meta_rows: list, table_headers: list, table_rows: list, footer_lines: list) -> bytes:
    """Pure-Python standards-compliant PDF 1.4 generator for IT Handover and Offboarding Clearance certificates."""
    content_cmds = []
    # Header banner box
    content_cmds.append("0.118 0.227 0.541 rg 36 742 540 54 re f")
    content_cmds.append("1 1 1 rg BT /F2 16 Tf 50 772 Td (" + _pdf_escape(title) + ") Tj ET")
    content_cmds.append("0.85 0.90 0.98 rg BT /F1 9.5 Tf 50 755 Td (" + _pdf_escape(subtitle) + ") Tj ET")

    y = 716
    content_cmds.append("0.07 0.09 0.15 rg")
    for k, v in meta_rows:
        content_cmds.append(f"BT /F2 10 Tf 42 {y} Td ({_pdf_escape(k)}:) Tj ET")
        content_cmds.append(f"BT /F1 10 Tf 175 {y} Td ({_pdf_escape(v)[:80]}) Tj ET")
        y -= 17

    y -= 8
    content_cmds.append("0.82 0.85 0.90 RG 0.8 w 42 " + str(y) + " m 570 " + str(y) + " l S")
    y -= 20

    if table_headers:
        content_cmds.append("0.94 0.96 0.98 rg 42 " + str(y - 5) + " 528 18 re f")
        content_cmds.append("0.118 0.227 0.541 rg")
        col_x = [48, 120, 275, 420, 500]
        for ci, h in enumerate(table_headers[:5]):
            cx = col_x[ci] if ci < len(col_x) else 48 + ci * 100
            content_cmds.append(f"BT /F2 9 Tf {cx} {y} Td ({_pdf_escape(h)[:28]}) Tj ET")
        y -= 20

        content_cmds.append("0.15 0.18 0.24 rg")
        for r in table_rows[:22]:
            if y < 110:
                break
            for ci, val in enumerate(r[:5]):
                cx = col_x[ci] if ci < len(col_x) else 48 + ci * 100
                content_cmds.append(f"BT /F1 8.8 Tf {cx} {y} Td ({_pdf_escape(val)[:30]}) Tj ET")
            y -= 16

    y = max(min(y - 18, 220), 68)
    content_cmds.append("0.82 0.85 0.90 RG 0.8 w 42 " + str(y + 12) + " m 570 " + str(y + 12) + " l S")
    content_cmds.append("0.30 0.35 0.42 rg")
    for line in footer_lines:
        if y < 32:
            break
        content_cmds.append(f"BT /F1 9 Tf 42 {y} Td ({_pdf_escape(line)[:98]}) Tj ET")
        y -= 14

    stream_data = "\n".join(content_cmds).encode('latin-1', 'replace')
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 820] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n",
        f"6 0 obj << /Length {len(stream_data)} >>\nstream\n".encode('ascii') + stream_data + b"\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode('ascii'))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode('ascii'))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode('ascii'))
    return bytes(out)


# --- 1. Printable & Downloadable Scannable QR Asset Labels + Detail Page ---

def _get_server_base_url() -> str:
    if has_request_context() and hasattr(g, '_req_base_url'):
        return g._req_base_url
    base_url = _resolve_app_base_url(require_trusted_for_unauth=False)
    if has_request_context():
        g._req_base_url = base_url
    return base_url


def _build_asset_qr_payload(row: dict) -> str:
    base_url = _get_server_base_url()
    sn = str(row.get('serial_number') or row.get('barcode') or f"ASSET-{row['id']}").strip()
    return f"{base_url}/asset/{row['id']}?sn={urllib.parse.quote(sn)}"


def _load_pil_font(size: int):
    from PIL import ImageFont
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def _render_qr_label_png(row: dict, branding: dict) -> bytes:
    from PIL import ImageDraw
    w, h = 760, 300
    img = Image.new('RGB', (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)

    # Border & top brand bar
    draw.rectangle([2, 2, w - 3, h - 3], outline=(203, 213, 225), width=2)
    draw.rectangle([2, 2, w - 3, 52], fill=(30, 58, 138))

    font_title = _load_pil_font(18)
    font_big = _load_pil_font(22)
    font_med = _load_pil_font(15)
    font_sm = _load_pil_font(13)

    brand_name = str(branding.get('app_name') or 'IT Asset Manager')[:36]
    text_x = 18
    if branding.get('has_logo') and branding.get('logo_filename'):
        lpath = _safe_branding_path(branding['logo_filename'])
        if lpath and os.path.isfile(lpath):
            try:
                logo_im = Image.open(lpath).convert('RGBA')
                logo_im.thumbnail((34, 34))
                img.paste(logo_im, (14, 9), logo_im)
                text_x = 56
            except Exception:
                pass

    draw.text((text_x, 15), brand_name, fill=(255, 255, 255), font=font_title)
    draw.text((w - 155, 16), f"ASSET #{row['id']}", fill=(219, 234, 254), font=font_title)

    # Crisp QR Matrix on left
    qr_payload = _build_asset_qr_payload(row)
    bc = zxingcpp.create_barcode(qr_payload, zxingcpp.BarcodeFormat.QRCode)
    mat = zxingcpp.write_barcode_to_image(bc)
    qr_pil = Image.fromarray(mat).convert('L').resize((205, 205), Image.Resampling.NEAREST)
    img.paste(qr_pil.convert('RGB'), (22, 68))

    # Metadata block on right
    sn = str(row.get('serial_number') or row.get('barcode') or f"ASSET-{row['id']}")
    dev_title = f"{row.get('manufacturer') or ''} {row.get('model') or ''}".strip() or (row.get('device_name') or 'IT Asset')
    cat = str(row.get('asset_type') or 'Device')
    host = str(row.get('device_name') or row.get('hostname') or '—')
    assigned = str(row.get('assigned_to') or 'Unassigned')

    rx = 248
    draw.text((rx, 70), f"S/N: {sn[:32]}", fill=(17, 24, 39), font=font_big)
    draw.text((rx, 108), f"Model: {dev_title[:38]}", fill=(30, 41, 59), font=font_med)
    draw.text((rx, 138), f"Type: {cat[:22]}  |  Host: {host[:24]}", fill=(71, 85, 105), font=font_med)
    draw.text((rx, 168), f"Assigned: {assigned[:34]}", fill=(71, 85, 105), font=font_med)
    draw.rectangle([rx, 212, w - 22, 213], fill=(226, 232, 240))
    draw.text((rx, 228), "Scan QR to view full hardware, warranty & audit details", fill=(37, 99, 235), font=font_sm)

    out = io.BytesIO()
    img.save(out, format='PNG')
    return out.getvalue()


def _build_qr_labels_pdf(rows: list, branding: dict) -> bytes:
    """Generates a multi-page vector QR sticker sheet (%PDF-1.4) with 8 crisp labels per page."""
    brand_name = str(branding.get('app_name') or 'IT Asset Manager')[:32]
    pages_cmds = []
    per_page = 8
    for p_start in range(0, len(rows), per_page):
        chunk = rows[p_start:p_start + per_page]
        cmds = []
        cmds.append("0.118 0.227 0.541 rg BT /F2 12 Tf 32 786 Td (" + _pdf_escape(f"{brand_name} - Printable QR Asset Labels") + ") Tj ET")
        for idx, r in enumerate(chunk):
            col = idx % 2
            row_i = idx // 2
            lx = 30 + col * 282
            ly = 602 - row_i * 182
            lw, lh = 266, 164

            # Sticker border & header
            cmds.append(f"0.75 0.80 0.86 RG 0.8 w {lx} {ly} {lw} {lh} re S")
            cmds.append(f"0.118 0.227 0.541 rg {lx} {ly + lh - 24} {lw} 24 re f")
            cmds.append(f"1 1 1 rg BT /F2 9 Tf {lx + 8} {ly + lh - 16} Td ({_pdf_escape(brand_name[:22])} | #{r['id']}) Tj ET")

            # Native Vector QR Matrix (coalesce horizontal runs to cut PDF stream size ~55%)
            qr_payload = _build_asset_qr_payload(r)
            bc = zxingcpp.create_barcode(qr_payload, zxingcpp.BarcodeFormat.QRCode)
            mat = np.asarray(zxingcpp.write_barcode_to_image(bc))
            n_mod_y, n_mod_x = mat.shape[:2]
            qr_size = 96.0
            cell = qr_size / max(1, n_mod_x, n_mod_y)
            qx0 = lx + 10.0
            qy0 = ly + 28.0
            cmds.append("0 0 0 rg")
            for ry in range(n_mod_y):
                row_vals = mat[ry]
                py = qy0 + (n_mod_y - 1 - ry) * cell
                rx_i = 0
                while rx_i < n_mod_x:
                    if int(row_vals[rx_i]) < 128:
                        run_start = rx_i
                        while rx_i < n_mod_x and int(row_vals[rx_i]) < 128:
                            rx_i += 1
                        px = qx0 + run_start * cell
                        rw = (rx_i - run_start) * cell
                        cmds.append(f"{px:.2f} {py:.2f} {rw:.2f} {cell:.2f} re f")
                    else:
                        rx_i += 1

            # Text block right of QR
            sn = str(r.get('serial_number') or r.get('barcode') or f"ASSET-{r['id']}")
            dev_title = f"{r.get('manufacturer') or ''} {r.get('model') or ''}".strip() or (r.get('device_name') or 'IT Asset')
            cat = str(r.get('asset_type') or 'Device')
            host = str(r.get('device_name') or r.get('hostname') or '-')
            assigned = str(r.get('assigned_to') or 'Unassigned')

            tx = lx + 114
            cmds.append("0.07 0.09 0.15 rg")
            cmds.append(f"BT /F2 9.5 Tf {tx} {ly + 118} Td ({_pdf_escape('S/N: ' + sn[:22])}) Tj ET")
            cmds.append("0.20 0.25 0.33 rg")
            cmds.append(f"BT /F1 8.5 Tf {tx} {ly + 100} Td ({_pdf_escape(dev_title[:24])}) Tj ET")
            cmds.append(f"BT /F1 8 Tf {tx} {ly + 84} Td ({_pdf_escape('Type: ' + cat[:20])}) Tj ET")
            cmds.append(f"BT /F1 8 Tf {tx} {ly + 68} Td ({_pdf_escape('Host: ' + host[:20])}) Tj ET")
            cmds.append(f"BT /F1 8 Tf {tx} {ly + 52} Td ({_pdf_escape('User: ' + assigned[:20])}) Tj ET")
            cmds.append("0.15 0.39 0.92 rg")
            cmds.append(f"BT /F1 7 Tf {lx + 10} {ly + 12} Td ({_pdf_escape('Scan QR for full device details')}) Tj ET")

        pages_cmds.append("\n".join(cmds).encode('latin-1', 'replace'))

    # Assemble multi-page PDF
    # Objects: 1 Catalog, 2 Pages, 3 Font F1, 4 Font F2, then (Page + Stream) pairs starting at id 5
    page_ids = [5 + i * 2 for i in range(len(pages_cmds))]
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        f"2 0 obj << /Type /Pages /Kids [{' '.join(f'{pid} 0 R' for pid in page_ids)}] /Count {len(page_ids)} >> endobj\n".encode('ascii'),
        b"3 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n",
    ]
    for i, stream_bytes in enumerate(pages_cmds):
        pid = 5 + i * 2
        cid = pid + 1
        objs.append(f"{pid} 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 820] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {cid} 0 R >> endobj\n".encode('ascii'))
        objs.append(f"{cid} 0 obj << /Length {len(stream_bytes)} >>\nstream\n".encode('ascii') + stream_bytes + b"\nendstream\nendobj\n")

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode('ascii'))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode('ascii'))
    out.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode('ascii'))
    return bytes(out)


@app.get('/asset/<int:asset_id>')
def view_asset_detail_page(asset_id):
    ctx = get_current_user_context()
    if ctx is None:
        return redirect(f"/login?next=/asset/{asset_id}")
    if asset_id <= 0:
        return "Asset not found", 404
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return "Asset not found", 404
        if not user_owns_asset(db, ctx, row):
            return "Forbidden: You can only view assets assigned to you", 403
        asset = serialize_asset(row)
        attach_employee_details(db, [asset])
        repairs = [dict(r) for r in db.execute('SELECT * FROM asset_repairs WHERE asset_id=? ORDER BY id DESC', (asset_id,)).fetchall()]
        logs = [dict(l) for l in db.execute('SELECT * FROM asset_logs WHERE asset_id=? ORDER BY id DESC LIMIT 20', (asset_id,)).fetchall()]
        qr_payload = _build_asset_qr_payload(row)
        qr_svg = _generate_qr_svg(qr_payload)
    return render_template('asset_detail.html', asset=asset, repairs=repairs, logs=logs, qr_payload=qr_payload, qr_svg=qr_svg)


@app.get('/api/assets/<int:asset_id>/qr.svg')
@protected
def get_asset_qr_svg(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden', ok=False), 403
    payload = _build_asset_qr_payload(row)
    svg = _generate_qr_svg(payload)
    return Response(svg, mimetype='image/svg+xml', headers={'Cache-Control': 'no-store'})


@app.get('/api/assets/<int:asset_id>/label.png')
@protected
def download_asset_label_png(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden', ok=False), 403
        branding = _get_branding_settings(db)
    png_bytes = _render_qr_label_png(row, branding)
    safe_sn = re.sub(r'[^A-Za-z0-9_-]', '_', str(row.get('serial_number') or asset_id))
    return Response(
        png_bytes,
        mimetype='image/png',
        headers={'Content-Disposition': f'attachment; filename="Asset_Label_{asset_id}_{safe_sn}.png"', 'X-Content-Type-Options': 'nosniff'}
    )


@app.get('/api/assets/<int:asset_id>/label.pdf')
@protected
def download_single_asset_label_pdf(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden', ok=False), 403
        branding = _get_branding_settings(db)
    pdf_bytes = _build_qr_labels_pdf([row], branding)
    safe_sn = re.sub(r'[^A-Za-z0-9_-]', '_', str(row.get('serial_number') or asset_id))
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename="Asset_Label_{asset_id}_{safe_sn}.pdf"'}
    )


@app.post('/api/assets/labels/pdf')
@protected
def download_bulk_qr_labels_pdf():
    data = request.get_json(silent=True) or {}
    raw_ids = data.get('ids') or []
    ids = [ai.to_int(x, None) for x in raw_ids]
    ids = [x for x in ids if x and x > 0][:200]
    if not ids:
        return jsonify(error='Select at least one asset'), 400
    ctx = get_current_user_context()
    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        placeholders = ','.join(['?'] * len(ids))
        rows = db.execute(f"SELECT * FROM assets WHERE id IN ({placeholders}){scope_sql} ORDER BY id ASC", ids + scope_params).fetchall()
        branding = _get_branding_settings(db)
    if not rows:
        return jsonify(error='No accessible assets selected'), 404
    pdf_bytes = _build_qr_labels_pdf(rows, branding)
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={'Content-Disposition': 'attachment; filename="Asset_QR_Labels_Sheet.pdf"'}
    )


@app.post('/api/assets/labels/print')
@protected
def build_printable_qr_labels():
    data = request.get_json(silent=True) or {}
    raw_ids = data.get('ids') or []
    ids = [ai.to_int(x, None) for x in raw_ids]
    ids = [x for x in ids if x and x > 0][:200]
    if not ids:
        return jsonify(error='Select at least one asset to print labels'), 400

    ctx = get_current_user_context()
    labels = []
    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        placeholders = ','.join(['?'] * len(ids))
        rows = db.execute(
            f"SELECT * FROM assets WHERE id IN ({placeholders}){scope_sql} ORDER BY id ASC",
            ids + scope_params
        ).fetchall()
        for r in rows:
            sn = r.get('serial_number') or r.get('barcode') or f"ASSET-{r['id']}"
            qr_url = _build_asset_qr_payload(r)
            labels.append({
                'id': r['id'],
                'serial_number': sn,
                'asset_type': r.get('asset_type') or 'Device',
                'manufacturer': r.get('manufacturer') or '',
                'model': r.get('model') or '',
                'device_name': r.get('device_name') or '',
                'assigned_to': r.get('assigned_to') or 'Unassigned',
                'qr_url': qr_url,
                'detail_url': f"/asset/{r['id']}",
                'label_png_url': f"/api/assets/{r['id']}/label.png",
                'label_pdf_url': f"/api/assets/{r['id']}/label.pdf",
                'qr_svg': _generate_qr_svg(qr_url),
            })
    return jsonify(ok=True, labels=labels, count=len(labels))


# --- 2. Digital Handover Acceptance & Certificate PDF ---

@app.post('/api/assets/<int:asset_id>/handover/accept')
@require_admin
def accept_asset_handover(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    data = request.get_json(silent=True) or {}
    notes = clean(data.get('notes', ''), 500)
    ctx = get_current_user_context()
    actor = get_current_actor()
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden: You can only accept assets assigned to you', ok=False), 403
        if not (row.get('assigned_to') or '').strip():
            return jsonify(error='Asset must be assigned before handover can be accepted', ok=False), 400

        sig_name = clean(data.get('signature', ''), 120)
        default_actor = (ctx.get('full_name') or ctx.get('username') or actor) if ctx else actor
        accepted_by = sig_name or default_actor
        db.execute(
            'UPDATE assets SET handover_accepted_at=?, handover_accepted_by=?, handover_notes=?, updated_at=? WHERE id=?',
            (now, accepted_by, notes, now, asset_id)
        )
        log_asset_event(
            db, asset_id, 'MODIFIED',
            f"Asset handover digitally accepted by {accepted_by}",
            {'handover_accepted_at': now, 'handover_accepted_by': accepted_by, 'handover_notes': notes},
            changed_by=actor,
            asset_info=row
        )
        updated_row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        asset_obj = serialize_asset(updated_row)
        attach_employee_details(db, [asset_obj])

    return jsonify(ok=True, asset=asset_obj, message=f"Handover accepted for Asset #{asset_id}")


@app.get('/api/assets/<int:asset_id>/handover.pdf')
@protected
def download_asset_handover_pdf(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden', ok=False), 403
        asset = serialize_asset(row)
        attach_employee_details(db, [asset])

    emp = asset.get('assigned_employee') or {}
    meta_rows = [
        ('Certificate ID', f"HND-{asset['id']:04d}"),
        ('Asset Tag / Serial', f"#{asset['id']} | {asset.get('serial_number') or asset.get('barcode')}"),
        ('Device & Category', f"{asset.get('manufacturer', '')} {asset.get('model', '')} ({asset.get('asset_type', '')})".strip()),
        ('Hostname / OS', f"{asset.get('device_name') or '-'} | {asset.get('os_name') or '-'}"),
        ('Assigned Employee', f"{asset.get('assigned_to') or 'Unassigned'} ({emp.get('designation') or asset.get('department') or '-'})"),
        ('Assignment Date', asset.get('assigned_date') or '-'),
        ('Digital Acceptance', f"Accepted by {asset.get('handover_accepted_by')} at {asset.get('handover_accepted_at')}" if asset.get('handover_accepted_at') else 'Pending Employee Sign-Off'),
    ]
    table_headers = ['Field', 'Hardware Specification', 'Identifier / Detail']
    table_rows = [
        ['CPU', asset.get('cpu') or '-', asset.get('mac_address') or '-'],
        ['RAM', f"{asset.get('ram_size') or asset.get('ram') or '-'} ({asset.get('ram_vendor') or '-'})", asset.get('ram_serial') or '-'],
        ['Storage', f"{asset.get('storage_size') or asset.get('storage') or '-'} ({asset.get('storage_vendor') or '-'})", asset.get('storage_serial') or '-'],
        ['Motherboard', f"{asset.get('motherboard_mfg') or ''} {asset.get('motherboard_product') or ''}".strip() or '-', asset.get('motherboard_serial') or '-'],
        ['Purchase & Warranty', f"{asset.get('currency') or 'INR'} {asset.get('purchase_price') or '-'}", f"Warranty Exp: {asset.get('warranty_expiry') or '-'}"],
    ]
    footer_lines = [
        f"Condition / Handover Notes: {asset.get('handover_notes') or 'Good working condition verified at issue.'}",
        f"Generated by IT Asset Manager on {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
    ]
    pdf_bytes = _build_certificate_pdf(
        'IT ASSET HANDOVER & ACCEPTANCE CERTIFICATE',
        f"{_get_branding_settings().get('app_name', 'IT Asset Manager')} - Official Equipment Custody Record",
        meta_rows, table_headers, table_rows, footer_lines
    )
    fn = f"Handover_Asset_{asset['id']}_{re.sub(r'[^A-Za-z0-9_-]', '_', str(asset.get('serial_number') or asset['id']))}.pdf"
    return Response(pdf_bytes, mimetype='application/pdf', headers={'Content-Disposition': f'attachment; filename="{fn}"'})


# --- 2B. Employee Handover Requests -> Super Admin Accept / Decline Workflow ---

_HANDOVER_TARGET_STATUSES = ('Available', 'In Repair', 'Retired', 'Deprecated')


def _notify_super_admin_handover_request(db, req_row: dict, asset_row: dict):
    """Notifies configured IT alert recipients by email when an employee raises a handover request."""
    smtp_cfg = _load_smtp_config(db)
    raw_to = str(smtp_cfg.get('smtp_to') or '').strip()
    if not raw_to or not (smtp_cfg.get('smtp_host') or '').strip():
        return
    recipients = [x.strip() for x in re.split(r'[;,]', raw_to) if '@' in x.strip()]
    if not recipients:
        return
    branding = _get_branding_settings(db)
    app_name = branding.get('app_name') or 'IT Asset Manager'
    origin = _get_portal_base_url().rstrip('/')
    review_url = f"{origin}/#handovers" if origin else "/#handovers"
    dev_name = f"{asset_row.get('manufacturer') or ''} {asset_row.get('model') or ''}".strip() or asset_row.get('device_name') or asset_row.get('asset_type') or f"Asset #{asset_row['id']}"
    sn = asset_row.get('serial_number') or asset_row.get('barcode') or f"#{asset_row['id']}"
    emp_name = req_row.get('requested_by_name') or req_row.get('requested_by_username') or 'Employee'
    req_status = req_row.get('requested_status') or 'Available'
    reason = req_row.get('reason') or 'No additional notes provided'
    subject = f"[{app_name}] Handover Request #{req_row['id']}: {dev_name} ({sn})"
    text_body = (
        f"Employee Handover Request Pending Super Admin Review\n\n"
        f"Request ID : #{req_row['id']}\n"
        f"Employee   : {emp_name}\n"
        f"Device     : {dev_name} (S/N: {sn})\n"
        f"Target Status: {req_status}\n"
        f"Reason     : {reason}\n\n"
        f"Review & Accept/Decline in Super Admin Console:\n{review_url}\n"
    )
    html_body = (
        f"<div style='font-family:Inter,Arial,sans-serif;max-width:600px;margin:0 auto;color:#0F172A;'>"
        f"<h2 style='margin-bottom:8px;'>{html_lib.escape(str(app_name))} — Asset Handover Request</h2>"
        f"<p><strong>{html_lib.escape(str(emp_name))}</strong> has raised a handover request for an assigned device:</p>"
        f"<table style='width:100%;border-collapse:collapse;margin:12px 0;font-size:13px;'>"
        f"<tr><td style='padding:8px;border:1px solid #E2E8F0;font-weight:600;background:#F8FAFC;'>Device</td><td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(dev_name))} (<code>{html_lib.escape(str(sn))}</code>)</td></tr>"
        f"<tr><td style='padding:8px;border:1px solid #E2E8F0;font-weight:600;background:#F8FAFC;'>Requested Status</td><td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(req_status))}</td></tr>"
        f"<tr><td style='padding:8px;border:1px solid #E2E8F0;font-weight:600;background:#F8FAFC;'>Notes / Reason</td><td style='padding:8px;border:1px solid #E2E8F0;'>{html_lib.escape(str(reason))}</td></tr>"
        f"</table>"
        f"<p><a href='{html_lib.escape(review_url, quote=True)}' style='display:inline-block;background:#2563EB;color:#FFFFFF;text-decoration:none;font-weight:600;padding:10px 18px;border-radius:6px;'>Review Request</a></p>"
        f"</div>"
    )
    for to_addr in recipients[:5]:
        threading.Thread(
            target=lambda addr=to_addr: _send_smtp_email_sync(smtp_cfg, addr, subject, text_body, html_body),
            daemon=True,
        ).start()


def _notify_employee_handover_decision(db, req_row: dict, asset_row: dict, decision: str, final_status: str, review_notes: str = ''):
    """Notifies employee by email when their handover request is declined (or accepted without deassignment)."""
    emp = _find_employee_row(db, emp_id=req_row.get('employee_id') or asset_row.get('assigned_employee_id'), identifier=req_row.get('requested_by_name'))
    emp_email = (emp.get('email') or '').strip() if emp else ''
    if not emp_email and req_row.get('requested_by_user_id'):
        u = db.execute('SELECT email FROM users WHERE id=? LIMIT 1', (req_row['requested_by_user_id'],)).fetchone()
        emp_email = (u.get('email') or '').strip() if u else ''
    if not emp_email:
        return {'ok': True, 'email_status': 'no_employee_email'}
    smtp_cfg = _load_smtp_config(db)
    if not (smtp_cfg.get('smtp_host') or '').strip():
        return {'ok': True, 'email_to': emp_email, 'email_status': 'smtp_not_configured'}
    branding = _get_branding_settings(db)
    app_name = branding.get('app_name') or 'IT Asset Manager'
    origin = _get_portal_base_url().rstrip('/')
    portal_url = f"{origin}/portal" if origin else "/portal"
    dev_name = f"{asset_row.get('manufacturer') or ''} {asset_row.get('model') or ''}".strip() or asset_row.get('device_name') or asset_row.get('asset_type') or f"Asset #{asset_row['id']}"
    sn = asset_row.get('serial_number') or asset_row.get('barcode') or f"#{asset_row['id']}"
    emp_name = (emp.get('name') if emp else '') or req_row.get('requested_by_name') or 'Employee'
    verdict = 'Accepted' if decision == 'accept' else 'Declined'
    subject = f"[{app_name}] Handover Request {verdict}: {dev_name}"
    text_body = (
        f"Hello {emp_name},\n\n"
        f"Your handover request (#{req_row['id']}) for {dev_name} (S/N: {sn}) was {verdict.lower()} by Super Admin.\n"
        f"Device Status: {final_status}\n"
        + (f"Reviewer Notes: {review_notes}\n" if review_notes else '')
        + f"\nOpen Employee Portal: {portal_url}\n"
    )
    html_body = (
        f"<div style='font-family:Inter,Arial,sans-serif;max-width:580px;margin:0 auto;color:#0F172A;'>"
        f"<h2>{html_lib.escape(str(app_name))} — Handover Request {verdict}</h2>"
        f"<p>Hello <strong>{html_lib.escape(str(emp_name))}</strong>,</p>"
        f"<p>Your handover request <strong>#{int(req_row['id'])}</strong> for <strong>{html_lib.escape(str(dev_name))}</strong> (<code>{html_lib.escape(str(sn))}</code>) has been <strong>{verdict}</strong>.</p>"
        f"<p><strong>Current Device Status:</strong> {html_lib.escape(str(final_status))}</p>"
        + (f"<p><strong>Super Admin Notes:</strong> {html_lib.escape(str(review_notes))}</p>" if review_notes else '')
        + f"<p style='margin-top:16px;'><a href='{html_lib.escape(portal_url, quote=True)}' style='display:inline-block;background:#2563EB;color:#FFF;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600;'>Open Employee Portal</a></p>"
        f"</div>"
    )
    threading.Thread(
        target=lambda: _send_smtp_email_sync(smtp_cfg, emp_email, subject, text_body, html_body),
        daemon=True,
    ).start()
    return {'ok': True, 'email_to': emp_email, 'email_status': 'queued'}


@app.post('/api/portal/handover-requests')
@protected
def create_portal_handover_request():
    """Allows an employee to raise a handover/return request for a device currently assigned to them."""
    data = request.get_json(silent=True) or {}
    asset_id = ai.to_int(data.get('asset_id'), 0)
    if asset_id <= 0:
        return jsonify(error='Valid asset_id is required', ok=False), 400
    requested_status = clean(data.get('requested_status', 'Available'), 50) or 'Available'
    if requested_status not in _HANDOVER_TARGET_STATUSES:
        return jsonify(
            error=f"Invalid target status '{requested_status}'. Allowed: {', '.join(_HANDOVER_TARGET_STATUSES)}",
            ok=False,
        ), 400
    reason = clean(data.get('reason', ''), 1000)
    ctx = get_current_user_context()
    actor = get_current_actor()
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        row = db.execute('SELECT * FROM assets WHERE id=? LIMIT 1', (asset_id,)).fetchone()
        if not row:
            return jsonify(error='Asset not found', ok=False), 404
        if not user_owns_asset(db, ctx, row):
            return jsonify(error='Forbidden: You can only raise handover requests for devices assigned to you', ok=False), 403
        if not (row.get('assigned_to') or '').strip():
            return jsonify(error='Only currently assigned devices can be handed over', ok=False), 400

        existing_pending = db.execute(
            "SELECT id FROM handover_requests WHERE asset_id=? AND status='Pending' LIMIT 1",
            (asset_id,)
        ).fetchone()
        if existing_pending:
            return jsonify(
                error=f"Handover request #{existing_pending['id']} is already pending Super Admin review for this device",
                ok=False,
            ), 409

        emp = None
        if row.get('assigned_employee_id'):
            emp = db.execute('SELECT * FROM employees WHERE id=? LIMIT 1', (row['assigned_employee_id'],)).fetchone()
        if not emp and ctx and ctx.get('employee_id'):
            emp = db.execute('SELECT * FROM employees WHERE id=? LIMIT 1', (ctx['employee_id'],)).fetchone()
        if not emp and ctx and ctx.get('email'):
            emp = db.execute('SELECT * FROM employees WHERE LOWER(email)=LOWER(?) LIMIT 1', (ctx['email'],)).fetchone()
        if not emp:
            emp = _find_employee_row(db, identifier=(row.get('assigned_to') or (ctx.get('full_name') if ctx else '') or actor))

        emp_id = int(emp['id']) if emp else (int(ctx['employee_id']) if ctx and ctx.get('employee_id') else None)
        req_name = (emp['name'] if emp else '') or (ctx.get('full_name') if ctx else '') or row.get('assigned_to') or actor
        req_uname = (ctx.get('username') if ctx else '') or actor
        req_uid = int(ctx['id']) if ctx and ctx.get('id') else None

        cur = db.execute(
            '''INSERT INTO handover_requests
               (asset_id, employee_id, requested_by_user_id, requested_by_username, requested_by_name,
                requested_status, reason, status, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'Pending', ?, ?)''',
            (asset_id, emp_id, req_uid, req_uname, req_name, requested_status, reason, now, now)
        )
        req_id = cur.lastrowid
        req_row = dict(db.execute('SELECT * FROM handover_requests WHERE id=?', (req_id,)).fetchone())
        log_asset_event(
            db, asset_id, 'HANDOVER_REQUESTED',
            f"Handover request #{req_id} raised by {req_name} (requested status: {requested_status})",
            {'request_id': req_id, 'requested_status': requested_status, 'reason': reason},
            changed_by=actor,
            asset_info=row,
        )
        _notify_super_admin_handover_request(db, req_row, row)

    security_logger.info(
        f"HANDOVER_REQUEST_RAISED req_id={req_id} asset_id={asset_id} req_status='{requested_status}' by='{actor}' ip='{get_client_ip()}'"
    )
    return jsonify(
        ok=True,
        request=req_row,
        message=f"Handover request #{req_id} submitted for Super Admin approval.",
    ), 201


@app.post('/api/portal/handover-requests/<int:req_id>/cancel')
@protected
def cancel_portal_handover_request(req_id):
    """Allows the requesting employee (or Super Admin) to cancel a still-pending handover request."""
    if req_id <= 0:
        return jsonify(error='Handover request not found', ok=False), 404
    ctx = get_current_user_context()
    actor = get_current_actor()
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        req_row = db.execute('SELECT * FROM handover_requests WHERE id=? LIMIT 1', (req_id,)).fetchone()
        if not req_row:
            return jsonify(error='Handover request not found', ok=False), 404
        asset_row = db.execute('SELECT * FROM assets WHERE id=? LIMIT 1', (req_row['asset_id'],)).fetchone()
        is_owner = bool(ctx and req_row.get('requested_by_user_id') and int(req_row['requested_by_user_id']) == int(ctx.get('id') or 0))
        owns_asset = bool(asset_row and user_owns_asset(db, ctx, asset_row))
        is_sa = bool(ctx and ctx.get('role') == 'super_admin')
        if not (is_owner or owns_asset or is_sa):
            return jsonify(error='Forbidden', ok=False), 403
        if req_row.get('status') != 'Pending':
            return jsonify(error=f"Request #{req_id} is already '{req_row.get('status')}' and cannot be cancelled", ok=False), 409

        db.execute("UPDATE handover_requests SET status='Cancelled', updated_at=? WHERE id=?", (now, req_id))
        if asset_row:
            log_asset_event(
                db, asset_row['id'], 'HANDOVER_CANCELLED',
                f"Handover request #{req_id} cancelled by {actor}",
                {'request_id': req_id},
                changed_by=actor,
                asset_info=asset_row,
            )
        updated = dict(db.execute('SELECT * FROM handover_requests WHERE id=?', (req_id,)).fetchone())

    return jsonify(ok=True, request=updated, message=f"Handover request #{req_id} cancelled.")


@app.get('/api/handover-requests')
@require_super_admin
def list_handover_requests():
    """Super Admin queue of employee handover requests with counts and asset metadata."""
    status_filter = clean(request.args.get('status', 'All'), 32) or 'All'
    with connect() as db:
        where_sql = ''
        params = []
        if status_filter in ('Pending', 'Accepted', 'Declined', 'Cancelled'):
            where_sql = 'WHERE hr.status = ?'
            params.append(status_filter)

        rows = db.execute(
            f'''SELECT hr.*,
                       a.serial_number, a.barcode, a.manufacturer, a.model, a.device_name,
                       a.asset_type, a.status AS current_asset_status, a.assigned_to AS current_assigned_to,
                       e.email AS employee_email, e.department AS employee_department, e.employee_code
                FROM handover_requests hr
                LEFT JOIN assets a ON a.id = hr.asset_id
                LEFT JOIN employees e ON e.id = hr.employee_id
                {where_sql}
                ORDER BY CASE WHEN hr.status='Pending' THEN 0 ELSE 1 END, hr.id DESC
                LIMIT 300''',
            params
        ).fetchall()

        cnt_rows = db.execute('SELECT status, COUNT(*) AS cnt FROM handover_requests GROUP BY status').fetchall()
        counts = {'pending': 0, 'accepted': 0, 'declined': 0, 'cancelled': 0, 'total': 0}
        for cr in cnt_rows:
            k = str(cr['status'] or '').lower()
            c = int(cr['cnt'] or 0)
            if k in counts:
                counts[k] = c
            counts['total'] += c

    return jsonify(ok=True, requests=[dict(r) for r in rows], counts=counts)


@app.post('/api/handover-requests/<int:req_id>/review')
@require_super_admin
def review_handover_request(req_id):
    """Super Admin accepts or declines an employee handover request and updates asset status/assignment."""
    if req_id <= 0:
        return jsonify(error='Handover request not found', ok=False), 404
    data = request.get_json(silent=True) or {}
    decision = clean(data.get('decision', ''), 20).lower()
    if decision not in ('accept', 'decline'):
        return jsonify(error="decision must be 'accept' or 'decline'", ok=False), 400
    review_notes = clean(data.get('review_notes', ''), 1000)
    target_status_raw = clean(data.get('target_status', ''), 50)
    ctx = get_current_user_context()
    actor = get_current_actor()
    reviewer_uid = int(ctx['id']) if ctx and ctx.get('id') else None
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        req_row = db.execute('SELECT * FROM handover_requests WHERE id=? LIMIT 1', (req_id,)).fetchone()
        if not req_row:
            return jsonify(error='Handover request not found', ok=False), 404
        if req_row.get('status') != 'Pending':
            return jsonify(error=f"Handover request #{req_id} has already been {req_row.get('status')}", ok=False), 409

        asset_row = db.execute('SELECT * FROM assets WHERE id=? LIMIT 1', (req_row['asset_id'],)).fetchone()
        if not asset_row:
            return jsonify(error='Referenced asset no longer exists', ok=False), 404

        asset_id = int(asset_row['id'])
        old_assigned = str(asset_row.get('assigned_to') or '').strip()
        old_emp_id = asset_row.get('assigned_employee_id') or req_row.get('employee_id')

        if decision == 'decline':
            db.execute(
                '''UPDATE handover_requests
                   SET status='Declined', reviewed_by_user_id=?, reviewed_by=?, review_notes=?, reviewed_at=?, updated_at=?
                   WHERE id=?''',
                (reviewer_uid, actor, review_notes, now, now, req_id)
            )
            log_asset_event(
                db, asset_id, 'HANDOVER_DECLINED',
                f"Handover request #{req_id} declined by Super Admin {actor}" + (f" ({review_notes})" if review_notes else ''),
                {'request_id': req_id, 'review_notes': review_notes, 'kept_status': asset_row.get('status')},
                changed_by=actor,
                asset_info=asset_row,
            )
            updated_req = dict(db.execute('SELECT * FROM handover_requests WHERE id=?', (req_id,)).fetchone())
            asset_obj = serialize_asset(asset_row)
            attach_employee_details(db, [asset_obj])
            emp_notif = _notify_employee_handover_decision(db, updated_req, asset_row, 'decline', asset_row.get('status') or 'Assigned', review_notes)
            security_logger.info(
                f"HANDOVER_REQUEST_DECLINED req_id={req_id} asset_id={asset_id} by='{actor}' ip='{get_client_ip()}'"
            )
            return jsonify(
                ok=True,
                decision='declined',
                request=updated_req,
                asset=asset_obj,
                employee_notification=emp_notif,
                message=f"Handover request #{req_id} declined. Device remains {asset_row.get('status') or 'Assigned'}.",
            )

        # Accept flow -> update device status (and deassign if status != 'Assigned')
        final_status = target_status_raw or req_row.get('requested_status') or 'Available'
        if final_status not in VALID_STATUSES:
            return jsonify(error=f"Invalid target status '{final_status}'. Allowed: {', '.join(VALID_STATUSES)}", ok=False), 400

        db.execute(
            '''UPDATE handover_requests
               SET status='Accepted', approved_status=?, reviewed_by_user_id=?, reviewed_by=?, review_notes=?, reviewed_at=?, updated_at=?
               WHERE id=?''',
            (final_status, reviewer_uid, actor, review_notes, now, now, req_id)
        )

        if final_status == 'Assigned':
            notes_joined = review_notes or req_row.get('reason') or asset_row.get('handover_notes') or ''
            db.execute(
                'UPDATE assets SET status=?, handover_accepted_at=?, handover_accepted_by=?, handover_notes=?, updated_at=? WHERE id=?',
                ('Assigned', now, req_row.get('requested_by_name') or old_assigned or actor, notes_joined, now, asset_id)
            )
            log_asset_event(
                db, asset_id, 'HANDOVER_APPROVED',
                f"Handover request #{req_id} accepted by Super Admin {actor} (status: Assigned)",
                {'request_id': req_id, 'approved_status': 'Assigned', 'review_notes': review_notes},
                changed_by=actor,
                asset_info=asset_row,
            )
        else:
            if final_status == 'Deprecated':
                dep_reason = review_notes or req_row.get('reason') or f"Handover accepted as Deprecated by {actor}"
                db.execute(
                    '''UPDATE assets
                       SET assigned_to='', assigned_employee_id=NULL, assigned_date='', status='Deprecated',
                           deprecated_at=?, deprecation_reason=?, handover_accepted_at=NULL,
                           handover_accepted_by=NULL, handover_notes=NULL, updated_at=?
                       WHERE id=?''',
                    (now, dep_reason, now, asset_id)
                )
            else:
                db.execute(
                    '''UPDATE assets
                       SET assigned_to='', assigned_employee_id=NULL, assigned_date='', status=?,
                           handover_accepted_at=NULL, handover_accepted_by=NULL, handover_notes=NULL, updated_at=?
                       WHERE id=?''',
                    (final_status, now, asset_id)
                )
            log_asset_event(
                db, asset_id, 'HANDOVER_APPROVED',
                f"Handover request #{req_id} accepted by Super Admin {actor} — device returned from {old_assigned or req_row.get('requested_by_name')} -> {final_status}",
                {
                    'request_id': req_id,
                    'previous_assigned_to': old_assigned,
                    'approved_status': final_status,
                    'review_notes': review_notes,
                },
                changed_by=actor,
                asset_info=asset_row,
            )

        updated_req = dict(db.execute('SELECT * FROM handover_requests WHERE id=?', (req_id,)).fetchone())
        updated_asset = db.execute('SELECT * FROM assets WHERE id=? LIMIT 1', (asset_id,)).fetchone()
        asset_obj = serialize_asset(updated_asset)
        attach_employee_details(db, [asset_obj])

        if final_status != 'Assigned' and (old_assigned or old_emp_id):
            emp_notif = _notify_employee_deassignment(
                db,
                emp_id=old_emp_id,
                assignee_name=old_assigned or req_row.get('requested_by_name') or '',
                assets_list=[asset_obj],
                new_status=final_status,
                reason='deassigned',
            )
        else:
            emp_notif = _notify_employee_handover_decision(db, updated_req, updated_asset, 'accept', final_status, review_notes)

    security_logger.info(
        f"HANDOVER_REQUEST_ACCEPTED req_id={req_id} asset_id={asset_id} new_status='{final_status}' by='{actor}' ip='{get_client_ip()}'"
    )
    return jsonify(
        ok=True,
        decision='accepted',
        approved_status=final_status,
        request=updated_req,
        asset=asset_obj,
        employee_notification=emp_notif,
        message=f"Handover request #{req_id} accepted. Asset #{asset_id} status changed to {final_status}.",
    )


# --- 3. Maintenance & Repair Tickets + TCO ---

@app.get('/api/repairs')
@protected
def list_repairs():
    status_filter = clean(request.args.get('status', 'All'), 32)
    ctx = get_current_user_context()
    with connect() as db:
        scope_sql, scope_params = build_user_scope_sql(db, ctx)
        scoped_asset_ids = [r['id'] for r in db.execute(f'SELECT id FROM assets WHERE 1=1{scope_sql}', scope_params).fetchall()]
        if ctx and ctx.get('role') == 'user' and not scoped_asset_ids:
            return jsonify(repairs=[], total_cost=0.0, open_count=0)

        where = ['1=1']
        params = []
        if status_filter and status_filter != 'All':
            where.append('r.status = ?')
            params.append(status_filter)
        if ctx and ctx.get('role') == 'user':
            where.append(f"r.asset_id IN ({','.join(['?'] * len(scoped_asset_ids))})")
            params.extend(scoped_asset_ids)

        rows = db.execute(
            f'''SELECT r.*, a.serial_number, a.barcode, a.manufacturer, a.model, a.device_name, a.asset_type
                FROM asset_repairs r
                LEFT JOIN assets a ON a.id = r.asset_id
                WHERE {' AND '.join(where)}
                ORDER BY CASE WHEN r.status='Resolved' THEN 1 ELSE 0 END, r.id DESC
                LIMIT 500''',
            params
        ).fetchall()
        repairs = []
        total_cost = 0.0
        open_count = 0
        for row in rows:
            d = dict(row)
            d['cost'] = float(d.get('cost') or 0)
            d['is_warranty_claim'] = bool(d.get('is_warranty_claim'))
            total_cost += d['cost']
            if d.get('status') != 'Resolved':
                open_count += 1
            repairs.append(d)
    return jsonify(repairs=repairs, total_cost=round(total_cost, 2), open_count=open_count)


@app.get('/api/assets/<int:asset_id>/repairs')
@protected
def list_asset_repairs(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    ctx = get_current_user_context()
    with connect() as db:
        asset_row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not asset_row:
            return jsonify(error='Asset not found'), 404
        if not user_owns_asset(db, ctx, asset_row):
            return jsonify(error='Forbidden', ok=False), 403
        rows = db.execute('SELECT * FROM asset_repairs WHERE asset_id=? ORDER BY id DESC', (asset_id,)).fetchall()
        repairs = []
        total_cost = 0.0
        for r in rows:
            d = dict(r)
            d['cost'] = float(d.get('cost') or 0)
            d['is_warranty_claim'] = bool(d.get('is_warranty_claim'))
            total_cost += d['cost']
            repairs.append(d)
    return jsonify(repairs=repairs, total_cost=round(total_cost, 2), asset=serialize_asset(asset_row))


@app.post('/api/assets/<int:asset_id>/repairs')
@require_admin
def create_asset_repair(asset_id):
    if asset_id <= 0:
        return jsonify(error='Asset not found'), 404
    data = request.get_json(silent=True) or {}
    issue_title = clean(data.get('issue_title'), 255)
    if not issue_title:
        return jsonify(error='Issue summary title is required'), 400
    issue_details = clean(data.get('issue_details', ''), 2000)
    vendor_name = clean(data.get('vendor_name', ''), 255)
    ticket_ref = clean(data.get('ticket_ref', ''), 120)
    status = clean(data.get('status', 'Open'), 32)
    if status not in ('Open', 'In Progress', 'Resolved'):
        status = 'Open'
    cost = ai.to_float(data.get('cost'), 0.0) or 0.0
    currency = (clean(data.get('currency', 'INR'), 16) or 'INR').upper()
    is_warranty = 1 if data.get('is_warranty_claim') else 0
    sent_date = ai.normalize_date_str(data.get('sent_date', '')) or datetime.now(UTC).strftime('%Y-%m-%d')
    expected_return = ai.normalize_date_str(data.get('expected_return_date', ''))
    set_in_repair = data.get('set_asset_in_repair', True)
    now = datetime.now(UTC).isoformat()
    actor = get_current_actor()

    with connect() as db:
        asset_row = db.execute('SELECT * FROM assets WHERE id=?', (asset_id,)).fetchone()
        if not asset_row:
            return jsonify(error='Asset not found'), 404
        resolved_at = now if status == 'Resolved' else ''
        cur = db.execute(
            '''INSERT INTO asset_repairs
               (asset_id, issue_title, issue_details, vendor_name, ticket_ref, status, cost, currency, is_warranty_claim, sent_date, expected_return_date, resolved_at, created_by, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (asset_id, issue_title, issue_details, vendor_name, ticket_ref, status, cost, currency, is_warranty, sent_date, expected_return, resolved_at, actor, now, now)
        )
        rep_id = cur.lastrowid
        if set_in_repair and status != 'Resolved' and asset_row.get('status') not in ('Deprecated', 'Retired'):
            db.execute('UPDATE assets SET status=?, updated_at=? WHERE id=?', ('In Repair', now, asset_id))
        log_asset_event(
            db, asset_id, 'MODIFIED',
            f"Repair ticket #{rep_id} opened: {issue_title}",
            {'repair_id': rep_id, 'vendor': vendor_name, 'cost': cost, 'currency': currency, 'warranty_claim': bool(is_warranty)},
            changed_by=actor,
            asset_info=asset_row
        )
        rep_row = dict(db.execute('SELECT * FROM asset_repairs WHERE id=?', (rep_id,)).fetchone())
        rep_row['cost'] = float(rep_row.get('cost') or 0)
        rep_row['is_warranty_claim'] = bool(rep_row.get('is_warranty_claim'))
    return jsonify(ok=True, repair=rep_row, message=f"Repair ticket #{rep_id} logged")


@app.put('/api/repairs/<int:repair_id>')
@require_admin
def update_asset_repair(repair_id):
    data = request.get_json(silent=True) or {}
    now = datetime.now(UTC).isoformat()
    actor = get_current_actor()
    with connect() as db:
        old = db.execute('SELECT * FROM asset_repairs WHERE id=?', (repair_id,)).fetchone()
        if not old:
            return jsonify(error='Repair ticket not found'), 404
        status = clean(data.get('status') or old.get('status'), 32)
        if status not in ('Open', 'In Progress', 'Resolved'):
            status = old.get('status') or 'Open'
        issue_title = clean(data.get('issue_title') or old.get('issue_title'), 255)
        issue_details = clean(data.get('issue_details') if 'issue_details' in data else (old.get('issue_details') or ''), 2000)
        vendor_name = clean(data.get('vendor_name') if 'vendor_name' in data else (old.get('vendor_name') or ''), 255)
        ticket_ref = clean(data.get('ticket_ref') if 'ticket_ref' in data else (old.get('ticket_ref') or ''), 120)
        cost = ai.to_float(data.get('cost'), None)
        if cost is None:
            cost = float(old.get('cost') or 0)
        is_warranty = 1 if (data.get('is_warranty_claim') if 'is_warranty_claim' in data else old.get('is_warranty_claim')) else 0
        expected_return = ai.normalize_date_str(data.get('expected_return_date', '')) if 'expected_return_date' in data else (old.get('expected_return_date') or '')
        resolved_at = (old.get('resolved_at') or now) if status == 'Resolved' else ''

        db.execute(
            '''UPDATE asset_repairs
               SET issue_title=?, issue_details=?, vendor_name=?, ticket_ref=?, status=?, cost=?, is_warranty_claim=?, expected_return_date=?, resolved_at=?, updated_at=?
               WHERE id=?''',
            (issue_title, issue_details, vendor_name, ticket_ref, status, cost, is_warranty, expected_return, resolved_at, now, repair_id)
        )
        asset_row = db.execute('SELECT * FROM assets WHERE id=?', (old['asset_id'],)).fetchone()
        if asset_row and status == 'Resolved' and asset_row.get('status') == 'In Repair':
            other_open = db.execute("SELECT COUNT(*) FROM asset_repairs WHERE asset_id=? AND status!='Resolved' AND id!=?", (old['asset_id'], repair_id)).fetchone()[0]
            if other_open == 0:
                restored_st = 'Assigned' if (asset_row.get('assigned_to') or '').strip() else 'Available'
                db.execute('UPDATE assets SET status=?, updated_at=? WHERE id=?', (restored_st, now, old['asset_id']))
        if asset_row:
            log_asset_event(
                db, old['asset_id'], 'MODIFIED',
                f"Repair ticket #{repair_id} updated ({status}): {issue_title}",
                {'repair_id': repair_id, 'status': status, 'cost': cost},
                changed_by=actor,
                asset_info=asset_row
            )
        updated = dict(db.execute('SELECT * FROM asset_repairs WHERE id=?', (repair_id,)).fetchone())
        updated['cost'] = float(updated.get('cost') or 0)
        updated['is_warranty_claim'] = bool(updated.get('is_warranty_claim'))
    return jsonify(ok=True, repair=updated)


@app.delete('/api/repairs/<int:repair_id>')
@require_super_admin
def delete_asset_repair(repair_id):
    with connect() as db:
        cur = db.execute('DELETE FROM asset_repairs WHERE id=?', (repair_id,))
        if cur.rowcount == 0:
            return jsonify(error='Repair ticket not found'), 404
    return jsonify(ok=True, message='Repair record deleted')


# --- 4. Warranty, EOL, Offline Device Alerts & Notification Dispatch ---

def _default_notif_settings():
    return {
        'warranty_lead_days': 30,
        'stale_agent_days': 30,
        'daily_digest_enabled': False,
        'webhook_url': '',
        'smtp_host': '',
        'smtp_port': 587,
        'smtp_username': '',
        'smtp_password': '',
        'smtp_use_tls': True,
        'smtp_from': '',
        'smtp_to': '',
    }


def _is_forbidden_ip_obj(ip_obj) -> bool:
    if hasattr(ip_obj, 'ipv4_mapped') and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or (not ip_obj.is_global)
    )


def _is_safe_webhook_url(raw_url: str) -> tuple:
    url = str(raw_url or '').strip()
    if not url:
        return True, ''
    if any(c in url for c in ('\r', '\n', '\x00')):
        return False, 'Invalid characters in webhook URL'
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ('https', 'http') or not parsed.hostname:
        return False, 'Webhook URL must be a valid http:// or https:// URL'
    if parsed.username or parsed.password:
        return False, 'Credentials inside webhook URL are not permitted'
    host = parsed.hostname.strip().lower().rstrip('.')
    blocked_hosts = ('localhost', '127.0.0.1', '::1', '0.0.0.0', 'metadata.google.internal', 'metadata', '169.254.169.254')
    if host in blocked_hosts or host.endswith(('.internal', '.local', '.localhost', '.lan', '.home', '.corp')):
        return False, 'Internal, local, or metadata webhook hosts are blocked for SSRF protection'
    try:
        ip_lit = ipaddress.ip_address(host.strip('[]'))
        if _is_forbidden_ip_obj(ip_lit):
            return False, 'Private, loopback, link-local, or reserved IP webhook targets are blocked for SSRF protection'
        return True, url
    except ValueError:
        pass
    try:
        resolved = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == 'https' else 80), type=socket.SOCK_STREAM)
        if not resolved:
            return False, 'Webhook hostname could not be resolved'
        for _, _, _, _, sockaddr in resolved:
            ip_obj = ipaddress.ip_address(sockaddr[0].split('%')[0])
            if _is_forbidden_ip_obj(ip_obj):
                return False, 'Webhook target resolves to a private, loopback, or restricted internal IP address'
    except Exception:
        return False, 'Webhook hostname could not be verified via DNS'
    return True, url


def _compute_alerts_overview(db, ctx=None):
    cfg = _get_system_setting(db, 'notifications', {}) or {}
    lead_days = ai.to_int(cfg.get('warranty_lead_days'), 30) or 30
    stale_days = ai.to_int(cfg.get('stale_agent_days'), 30) or 30
    scope_sql, scope_params = build_user_scope_sql(db, ctx) if ctx else ('', [])
    rows = db.execute(f'SELECT * FROM assets WHERE 1=1{scope_sql} ORDER BY id ASC', scope_params).fetchall()

    now_dt = datetime.now(UTC)
    expiring_warranties = []
    expired_warranties = []
    eol_assets = []
    stale_agents = []
    pending_handovers = []

    for r in rows:
        a = serialize_asset(r)
        dev_name = a.get('device_name') or f"{a.get('manufacturer') or ''} {a.get('model') or ''}".strip() or a.get('serial_number')
        base_item = {
            'asset_id': a['id'],
            'serial_number': a.get('serial_number') or a.get('barcode') or '',
            'device_name': dev_name,
            'asset_type': a.get('asset_type') or '',
            'assigned_to': a.get('assigned_to') or 'Unassigned',
        }
        w_days = a.get('warranty_days_remaining')
        w_exp = a.get('warranty_expiry') or ''
        if w_days is not None and a.get('status') not in ('Deprecated', 'Retired'):
            if w_days < 0:
                expired_warranties.append({**base_item, 'warranty_expiry': w_exp, 'days_remaining': w_days, 'tier': 'expired'})
            elif w_days <= lead_days:
                tier = '7d' if w_days <= 7 else ('15d' if w_days <= 15 else '30d')
                expiring_warranties.append({**base_item, 'warranty_expiry': w_exp, 'days_remaining': w_days, 'tier': tier})

        dep = a.get('depreciation') or {}
        if dep.get('depreciation_percent') is not None and dep['depreciation_percent'] >= 90 and a.get('status') not in ('Deprecated', 'Retired'):
            eol_assets.append({**base_item, 'depreciation_percent': dep['depreciation_percent'], 'purchase_date': a.get('purchase_date') or ''})

        last_seen = str(a.get('last_seen_at') or '').strip()
        if last_seen and a.get('status') not in ('Deprecated', 'Retired'):
            try:
                ls_dt = datetime.fromisoformat(last_seen.replace('Z', '+00:00'))
                if ls_dt.tzinfo is None:
                    ls_dt = ls_dt.replace(tzinfo=UTC)
                days_ago = int((now_dt - ls_dt).total_seconds() // 86400)
                if days_ago >= stale_days:
                    stale_agents.append({**base_item, 'last_seen_at': last_seen, 'days_ago': days_ago})
            except Exception:
                pass

        if (a.get('assigned_to') or '').strip() and not a.get('handover_accepted_at'):
            pending_handovers.append({**base_item, 'assigned_date': a.get('assigned_date') or ''})

    is_admin = bool(ctx and ctx.get('role') in ('admin', 'super_admin'))
    is_super_admin = bool(ctx and ctx.get('role') == 'super_admin')
    config_alerts = []
    if is_admin:
        for cr in db.execute('SELECT id, asset_id, asset_serial, device_name, title, changes_json, created_at FROM config_alerts WHERE is_dismissed=0 ORDER BY id DESC LIMIT 50').fetchall():
            if _config_alert_changes(cr.get('changes_json')):
                item = dict(cr)
                item.pop('changes_json', None)
                config_alerts.append(item)
            if len(config_alerts) >= 20:
                break

    pending_handover_requests = []
    pending_handover_requests_count = 0
    if is_super_admin:
        try:
            pending_handover_requests_count = int(db.execute("SELECT COUNT(*) FROM handover_requests WHERE status='Pending'").fetchone()[0] or 0)
            for hrr in db.execute(
                '''SELECT hr.id, hr.asset_id, hr.requested_by_name, hr.requested_status, hr.reason, hr.created_at,
                          a.serial_number, a.barcode, a.device_name, a.manufacturer, a.model
                   FROM handover_requests hr
                   LEFT JOIN assets a ON a.id = hr.asset_id
                   WHERE hr.status='Pending'
                   ORDER BY hr.id DESC LIMIT 15'''
            ).fetchall():
                pending_handover_requests.append(dict(hrr))
        except Exception:
            pending_handover_requests = []
            pending_handover_requests_count = 0

    open_repairs = db.execute("SELECT COUNT(*) FROM asset_repairs WHERE status != 'Resolved'").fetchone()[0] if is_admin else 0
    total_count = len(expiring_warranties) + len(expired_warranties) + len(eol_assets) + len(stale_agents) + len(config_alerts) + int(open_repairs) + pending_handover_requests_count

    return {
        'total_alerts': total_count,
        'warranty_lead_days': lead_days,
        'stale_agent_days': stale_days,
        'expiring_warranties': expiring_warranties[:25],
        'expired_warranties': expired_warranties[:25],
        'eol_assets': eol_assets[:25],
        'stale_agents': stale_agents[:25],
        'pending_handovers': pending_handovers[:25],
        'pending_handover_requests': pending_handover_requests,
        'pending_handover_requests_count': pending_handover_requests_count,
        'config_alerts': config_alerts,
        'open_repairs_count': int(open_repairs),
    }


def _send_alert_digest(db, overview: dict) -> dict:
    cfg = {**_default_notif_settings(), **(_get_system_setting(db, 'notifications', {}) or {})}
    lines = [
        f"IT Asset Manager Alert Summary ({datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')})",
        f"- Warranties Expiring Soon: {len(overview['expiring_warranties'])}",
        f"- Expired Warranties: {len(overview['expired_warranties'])}",
        f"- End-of-Life (>=90% Depreciated): {len(overview['eol_assets'])}",
        f"- Open Repair Tickets: {overview['open_repairs_count']}",
        f"- Offline/Stale Agents: {len(overview['stale_agents'])}",
        f"- Config Drift Alerts: {len(overview['config_alerts'])}",
    ]
    body_text = "\n".join(lines)
    sent_channels = []
    errors = []

    webhook_url = (cfg.get('webhook_url') or '').strip()
    if webhook_url:
        ok_url, reason = _is_safe_webhook_url(webhook_url)
        if not ok_url:
            errors.append(f"Webhook blocked: {reason}")
        else:
            try:
                import requests as _req
                resp = _req.post(webhook_url, json={'text': body_text}, timeout=8, allow_redirects=False)
                if 200 <= resp.status_code < 300:
                    sent_channels.append('webhook')
                elif 300 <= resp.status_code < 400:
                    errors.append("Webhook redirect blocked for SSRF protection")
                else:
                    errors.append(f"Webhook HTTP {resp.status_code}")
            except Exception as exc:
                logger.warning(f"Webhook dispatch error: {exc}")
                errors.append("Webhook delivery failed (check URL connectivity and server logs)")

    smtp_host = (cfg.get('smtp_host') or '').strip()
    smtp_to = (cfg.get('smtp_to') or '').strip()
    if smtp_host and smtp_to:
        if any(any(c in str(val or '') for c in ('\r', '\n', '\x00')) for val in (smtp_host, smtp_to, cfg.get('smtp_from'), cfg.get('smtp_username'))):
            errors.append("SMTP blocked: invalid control characters in mail settings")
        else:
            try:
                msg = EmailMessage()
                msg['Subject'] = f"[IT Asset Manager] Lifecycle & Warranty Alert Digest ({overview['total_alerts']} active)"
                msg['From'] = re.sub(r'[\r\n\x00]+', '', str(cfg.get('smtp_from') or cfg.get('smtp_username') or 'itam@localhost'))
                msg['To'] = re.sub(r'[\r\n\x00]+', '', str(smtp_to))
                msg.set_content(body_text)
                port = max(1, min(65535, int(cfg.get('smtp_port') or 587)))
                smtp_pw = _decrypt_secret(cfg.get('smtp_password') or '')
                with smtplib.SMTP(smtp_host, port, timeout=10) as srv:
                    if cfg.get('smtp_use_tls', True):
                        srv.starttls(context=ssl.create_default_context())
                    if cfg.get('smtp_username') and smtp_pw:
                        srv.login(cfg['smtp_username'], smtp_pw)
                    srv.send_message(msg)
                sent_channels.append('smtp')
            except Exception as exc:
                logger.warning(f"SMTP dispatch error: {exc}")
                errors.append("SMTP email delivery failed (check mail configuration and server logs)")

    return {'sent_channels': sent_channels, 'errors': errors, 'summary': body_text}


@app.get('/api/alerts/overview')
@protected
def get_alerts_overview():
    ctx = get_current_user_context()
    with connect() as db:
        overview = _compute_alerts_overview(db, ctx)
    return jsonify(ok=True, **overview)


@app.get('/api/settings/notifications')
@require_admin
def get_notification_settings():
    with connect() as db:
        cfg = {**_default_notif_settings(), **(_get_system_setting(db, 'notifications', {}) or {})}
    safe_cfg = dict(cfg)
    safe_cfg['has_smtp_password'] = bool(cfg.get('smtp_password'))
    safe_cfg['smtp_password'] = '********' if cfg.get('smtp_password') else ''
    return jsonify(ok=True, settings=safe_cfg)


@app.put('/api/settings/notifications')
@require_admin
def update_notification_settings():
    data = request.get_json(silent=True) or {}
    webhook_url = clean(data.get('webhook_url', ''), 500)
    if webhook_url:
        ok_url, msg = _is_safe_webhook_url(webhook_url)
        if not ok_url:
            return jsonify(error=msg, ok=False), 400

    with connect() as db:
        prev = {**_default_notif_settings(), **(_get_system_setting(db, 'notifications', {}) or {})}
        raw_pw = data.get('smtp_password')
        if raw_pw in (None, '', '********'):
            pw_to_save = _encrypt_secret(_decrypt_secret(prev.get('smtp_password', '')))
        else:
            pw_to_save = _encrypt_secret(str(raw_pw))
        smtp_host = clean(re.sub(r'[\r\n\x00]+', '', str(data.get('smtp_host', ''))), 255)
        smtp_user = clean(re.sub(r'[\r\n\x00]+', '', str(data.get('smtp_username', ''))), 255)
        smtp_from = clean(re.sub(r'[\r\n\x00]+', '', str(data.get('smtp_from', ''))), 255)
        smtp_to = clean(re.sub(r'[\r\n\x00]+', '', str(data.get('smtp_to', ''))), 500)
        smtp_port = max(1, min(65535, ai.to_int(data.get('smtp_port'), 587) or 587))
        updated = {
            'warranty_lead_days': max(1, min(365, ai.to_int(data.get('warranty_lead_days'), 30) or 30)),
            'stale_agent_days': max(1, min(365, ai.to_int(data.get('stale_agent_days'), 30) or 30)),
            'daily_digest_enabled': bool(data.get('daily_digest_enabled', False)),
            'webhook_url': webhook_url,
            'smtp_host': smtp_host,
            'smtp_port': smtp_port,
            'smtp_username': smtp_user,
            'smtp_password': pw_to_save,
            'smtp_use_tls': bool(data.get('smtp_use_tls', True)),
            'smtp_from': smtp_from,
            'smtp_to': smtp_to,
        }
        _set_system_setting(db, 'notifications', updated)

    safe_out = dict(updated)
    safe_out['has_smtp_password'] = bool(updated.get('smtp_password'))
    safe_out['smtp_password'] = '********' if updated.get('smtp_password') else ''
    return jsonify(ok=True, settings=safe_out, message='Notification & alert preferences saved')


@app.post('/api/alerts/dispatch')
@require_admin
def trigger_alert_dispatch():
    ctx = get_current_user_context()
    with connect() as db:
        overview = _compute_alerts_overview(db, ctx)
        res = _send_alert_digest(db, overview)
    if res['errors'] and not res['sent_channels']:
        return jsonify(ok=False, error='; '.join(res['errors']), summary=res['summary']), 400
    msg = (
        f"Alert digest dispatched via {', '.join(res['sent_channels'])}"
        if res['sent_channels']
        else "No SMTP/Webhook channel configured yet. Configure one in Settings -> Alerts & Notifications."
    )
    return jsonify(ok=True, **res, message=msg)


# --- 5. Software Licenses & Subscriptions ---

@app.get('/api/licenses')
@protected
def list_licenses():
    ctx = get_current_user_context()
    with connect() as db:
        is_admin = bool(ctx and ctx.get('role') in ('admin', 'super_admin'))
        emp_id = ctx.get('employee_id') if ctx else None
        uname = (ctx.get('username') or '').strip().lower() if ctx else ''
        fname = (ctx.get('full_name') or '').strip().lower() if ctx else ''

        lic_rows = db.execute('SELECT * FROM software_licenses ORDER BY id ASC').fetchall()
        assign_rows = db.execute('SELECT * FROM license_assignments ORDER BY id ASC').fetchall()
        by_lic = {}
        for ar in assign_rows:
            d = dict(ar)
            by_lic.setdefault(d['license_id'], []).append(d)

        licenses = []
        total_seats = 0
        used_seats = 0
        for lr in lic_rows:
            d = dict(lr)
            d['cost'] = float(d['cost']) if d.get('cost') is not None else None
            assigns = by_lic.get(d['id'], [])
            if not is_admin:
                assigns = [
                    a for a in assigns
                    if (emp_id and a.get('employee_id') == emp_id)
                    or ((a.get('assigned_to') or '').strip().lower() in (uname, fname) and (uname or fname))
                ]
                if not assigns:
                    continue
                d['license_key'] = '••••' if d.get('license_key') else ''
            d['assignments'] = assigns
            d['seats_used'] = len(by_lic.get(d['id'], []))
            d['seats_available'] = max(0, int(d.get('seats_total') or 0) - d['seats_used'])
            total_seats += int(d.get('seats_total') or 0)
            used_seats += d['seats_used']
            licenses.append(d)

    return jsonify(ok=True, licenses=licenses, total_seats=total_seats, used_seats=used_seats)


@app.post('/api/licenses')
@require_admin
def create_license():
    data = request.get_json(silent=True) or {}
    name = clean(data.get('software_name'), 255)
    if not name:
        return jsonify(error='Software name is required'), 400
    vendor = clean(data.get('vendor', ''), 255)
    lic_key = clean(data.get('license_key', ''), 255)
    lic_type = clean(data.get('license_type', 'Subscription'), 64) or 'Subscription'
    seats = max(1, ai.to_int(data.get('seats_total'), 1) or 1)
    renewal = ai.normalize_date_str(data.get('renewal_date', ''))
    cost = ai.to_float(data.get('cost'), None)
    currency = (clean(data.get('currency', 'INR'), 16) or 'INR').upper()
    notes = clean(data.get('notes', ''), 2000)
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        cur = db.execute(
            '''INSERT INTO software_licenses
               (software_name, vendor, license_key, license_type, seats_total, renewal_date, cost, currency, notes, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (name, vendor, lic_key, lic_type, seats, renewal, cost, currency, notes, now, now)
        )
        lic_id = cur.lastrowid
    security_logger.info(f"LICENSE_CREATED id={lic_id} name='{name}' by='{get_current_actor()}'")
    return jsonify(ok=True, id=lic_id, message=f"License '{name}' created")


@app.put('/api/licenses/<int:lic_id>')
@require_admin
def update_license(lic_id):
    data = request.get_json(silent=True) or {}
    now = datetime.now(UTC).isoformat()
    with connect() as db:
        old = db.execute('SELECT * FROM software_licenses WHERE id=?', (lic_id,)).fetchone()
        if not old:
            return jsonify(error='License not found'), 404
        name = clean(data.get('software_name') or old['software_name'], 255)
        vendor = clean(data.get('vendor') if 'vendor' in data else (old.get('vendor') or ''), 255)
        lic_key = clean(data.get('license_key') if 'license_key' in data else (old.get('license_key') or ''), 255)
        lic_type = clean(data.get('license_type') or old.get('license_type') or 'Subscription', 64)
        seats = max(1, ai.to_int(data.get('seats_total'), old.get('seats_total') or 1) or 1)
        renewal = ai.normalize_date_str(data.get('renewal_date', '')) if 'renewal_date' in data else (old.get('renewal_date') or '')
        cost = ai.to_float(data.get('cost'), old.get('cost'))
        currency = (clean(data.get('currency') or old.get('currency') or 'INR', 16) or 'INR').upper()
        notes = clean(data.get('notes') if 'notes' in data else (old.get('notes') or ''), 2000)

        db.execute(
            '''UPDATE software_licenses
               SET software_name=?, vendor=?, license_key=?, license_type=?, seats_total=?, renewal_date=?, cost=?, currency=?, notes=?, updated_at=?
               WHERE id=?''',
            (name, vendor, lic_key, lic_type, seats, renewal, cost, currency, notes, now, lic_id)
        )
    return jsonify(ok=True, message=f"License '{name}' updated")


@app.delete('/api/licenses/<int:lic_id>')
@require_super_admin
def delete_license(lic_id):
    with connect() as db:
        db.execute('DELETE FROM license_assignments WHERE license_id=?', (lic_id,))
        cur = db.execute('DELETE FROM software_licenses WHERE id=?', (lic_id,))
        if cur.rowcount == 0:
            return jsonify(error='License not found'), 404
    return jsonify(ok=True, message='License deleted')


@app.post('/api/licenses/<int:lic_id>/assign')
@require_admin
def assign_license_seat(lic_id):
    data = request.get_json(silent=True) or {}
    emp_id = ai.to_int(data.get('employee_id'), None)
    assigned_to = clean(data.get('assigned_to', ''), 255)
    asset_id = ai.to_int(data.get('asset_id'), None)
    assign_date = ai.normalize_date_str(data.get('assigned_date', '')) or datetime.now(UTC).strftime('%Y-%m-%d')
    notes = clean(data.get('notes', ''), 500)
    now = datetime.now(UTC).isoformat()

    with connect() as db:
        lic = db.execute('SELECT * FROM software_licenses WHERE id=?', (lic_id,)).fetchone()
        if not lic:
            return jsonify(error='License not found'), 404
        used = db.execute('SELECT COUNT(*) FROM license_assignments WHERE license_id=?', (lic_id,)).fetchone()[0]
        if used >= int(lic.get('seats_total') or 1):
            return jsonify(error='All seats for this license are currently allocated'), 400
        emp = _find_employee_row(db, emp_id=emp_id, identifier=assigned_to)
        if emp:
            emp_id = emp['id']
            assigned_to = emp['name']
        if not assigned_to and not asset_id:
            return jsonify(error='Employee or target asset required'), 400

        cur = db.execute(
            '''INSERT INTO license_assignments (license_id, employee_id, assigned_to, asset_id, assigned_date, notes, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)''',
            (lic_id, emp_id, assigned_to, asset_id, assign_date, notes, now)
        )
        aid = cur.lastrowid
    return jsonify(ok=True, id=aid, message=f"Assigned seat to {assigned_to or ('Asset #' + str(asset_id))}")


@app.delete('/api/licenses/assignments/<int:assign_id>')
@require_admin
def remove_license_assignment(assign_id):
    with connect() as db:
        cur = db.execute('DELETE FROM license_assignments WHERE id=?', (assign_id,))
        if cur.rowcount == 0:
            return jsonify(error='Assignment not found'), 404
    return jsonify(ok=True, message='License seat revoked')


# --- 6. Bulk Asset Operations ---

@app.post('/api/assets/bulk')
@require_admin
def bulk_asset_action():
    data = request.get_json(silent=True) or {}
    action = clean(data.get('action', ''), 40).lower()
    raw_ids = data.get('ids') or []
    ids = sorted({ai.to_int(x, None) for x in raw_ids if ai.to_int(x, None) and ai.to_int(x, None) > 0})
    if not ids:
        return jsonify(error='Select at least one asset'), 400

    ctx = get_current_user_context()
    actor = get_current_actor()
    now = datetime.now(UTC).isoformat()

    if action == 'delete':
        if not ctx or ctx.get('role') != 'super_admin':
            return jsonify(error='Forbidden: Super Admin access required for bulk delete', ok=False), 403
        deleted = 0
        with connect() as db:
            placeholders = ','.join(['?'] * len(ids))
            rows = db.execute(f'SELECT * FROM assets WHERE id IN ({placeholders})', ids).fetchall()
            for r in rows:
                snap = serialize_asset(r)
                log_asset_event(
                    db, None, 'DELETED',
                    f"Bulk deleted Asset #{r['id']} ({r.get('serial_number') or r.get('barcode')})",
                    {'deleted_at': now, 'snapshot': snap},
                    changed_by=actor, asset_info=r
                )
            cur = db.execute(f'DELETE FROM assets WHERE id IN ({placeholders})', ids)
            deleted = cur.rowcount
            for r in rows:
                if r.get('bill_filename'):
                    remove_unreferenced_bill_file(db, r['bill_filename'])
            resequence_asset_ids(db)
        return jsonify(ok=True, affected=deleted, message=f"Deleted {deleted} asset(s) and resequenced IDs cleanly")

    elif action == 'status':
        new_status = clean(data.get('status', ''), 50)
        if new_status not in VALID_STATUSES:
            return jsonify(error=f"Invalid status '{new_status}'"), 400
        with connect() as db:
            placeholders = ','.join(['?'] * len(ids))
            rows = db.execute(f'SELECT * FROM assets WHERE id IN ({placeholders})', ids).fetchall()
            if new_status in ('Deprecated', 'Retired'):
                db.execute(
                    f"UPDATE assets SET status=?, deprecated_at=CASE WHEN deprecated_at IS NULL OR deprecated_at='' THEN ? ELSE deprecated_at END, updated_at=? WHERE id IN ({placeholders})",
                    [new_status, now, now] + ids
                )
            else:
                db.execute(f'UPDATE assets SET status=?, updated_at=? WHERE id IN ({placeholders})', [new_status, now] + ids)
            for r in rows:
                if r.get('status') != new_status:
                    log_asset_event(
                        db, r['id'], 'STATUS_CHANGE',
                        f"Bulk status updated: {r.get('status')} -> {new_status}",
                        {'from': r.get('status'), 'to': new_status},
                        changed_by=actor, asset_info=r
                    )
        return jsonify(ok=True, affected=len(rows), message=f"Updated status to '{new_status}' for {len(rows)} asset(s)")

    elif action == 'assign':
        emp_id = ai.to_int(data.get('employee_id'), None)
        raw_name = clean(data.get('assigned_to', ''), 255)
        assign_date = ai.normalize_date_str(data.get('assigned_date', '')) or datetime.now(UTC).strftime('%Y-%m-%d')
        with connect() as db:
            emp = _find_employee_row(db, emp_id=emp_id, identifier=raw_name)
            if not emp and not raw_name:
                return jsonify(error='Select an employee or enter an assignee name'), 400
            assignee_name = emp['name'] if emp else raw_name
            linked_emp_id = emp['id'] if emp else None
            placeholders = ','.join(['?'] * len(ids))
            rows = db.execute(f'SELECT * FROM assets WHERE id IN ({placeholders})', ids).fetchall()
            db.execute(
                f'''UPDATE assets
                    SET assigned_to=?, assigned_employee_id=?, assigned_date=?, status='Assigned',
                        handover_accepted_at=NULL, handover_accepted_by=NULL, handover_notes=NULL, updated_at=?
                    WHERE id IN ({placeholders})''',
                [assignee_name, linked_emp_id, assign_date, now] + ids
            )
            for r in rows:
                log_asset_event(
                    db, r['id'], 'ASSIGNED',
                    f"Bulk assigned to {assignee_name}",
                    {'assigned_to': assignee_name, 'assigned_date': assign_date},
                    changed_by=actor, asset_info=r
                )
            updated_rows = db.execute(f'SELECT * FROM assets WHERE id IN ({placeholders})', ids).fetchall()
            prev_by_emp = {}
            for r in rows:
                old_nm = str(r.get('assigned_to') or '').strip()
                if old_nm and old_nm.lower() != assignee_name.lower():
                    key = (r.get('assigned_employee_id'), old_nm.lower())
                    prev_by_emp.setdefault(key, (r.get('assigned_employee_id'), old_nm, []))[2].append(serialize_asset(r))
            for prev_eid, prev_name, prev_assets in prev_by_emp.values():
                _notify_employee_deassignment(
                    db, emp_id=prev_eid, assignee_name=prev_name,
                    assets_list=prev_assets, new_status='Assigned', reason='reassigned',
                )
            notif = _provision_and_notify_employee_assignment(
                db, emp_id=linked_emp_id, assignee_name=assignee_name,
                assets_list=[serialize_asset(ur) for ur in updated_rows],
            )
        return jsonify(ok=True, affected=len(rows), employee_notification=notif, message=f"Assigned {len(rows)} asset(s) to {assignee_name}")

    return jsonify(error='Unsupported bulk action'), 400


# --- 7. Backup & Recovery + Daily Background Scheduler ---

_BACKUP_FILENAME_RE = re.compile(r'^backup_\d{8}_\d{6}\.zip$')
_BACKUP_TABLES = (
    'assets', 'employees', 'users', 'asset_logs', 'config_alerts',
    'asset_repairs', 'software_licenses', 'license_assignments', 'handover_requests', 'system_settings'
)


def _safe_backup_path(filename: str, for_write: bool = False) -> str:
    base = os.path.basename(str(filename or '').strip())
    if not _BACKUP_FILENAME_RE.match(base):
        return ''
    if for_write:
        target_dir, _, _ = _get_backups_dir()
        roots = [target_dir]
    else:
        roots = [BACKUPS_DIR, _FALLBACK_BACKUPS_DIR]
    for root_dir in roots:
        root = os.path.realpath(root_dir)
        resolved = os.path.realpath(os.path.join(root_dir, base))
        if resolved != os.path.join(root, base):
            continue
        if for_write or os.path.isfile(resolved):
            return resolved
    return ''


def create_system_backup(reason: str = 'manual', keep_last: int = 14) -> dict:
    bkp_dir, using_fallback, perm_warn = _get_backups_dir()
    ts = datetime.now(UTC).strftime('%Y%m%d_%H%M%S')
    filename = f'backup_{ts}.zip'
    target_path = os.path.join(bkp_dir, filename)

    db_dump = {'exported_at': datetime.now(UTC).isoformat(), 'reason': reason, 'tables': {}}
    with connect() as db:
        for tbl in _BACKUP_TABLES:
            try:
                rows = db.execute(f'SELECT * FROM `{tbl}`').fetchall()
                cleaned_rows = []
                for r in rows:
                    row_d = {}
                    for k, v in dict(r).items():
                        row_d[k] = float(v) if isinstance(v, Decimal) else v
                    cleaned_rows.append(row_d)
                db_dump['tables'][tbl] = cleaned_rows
            except Exception as tbl_err:
                logger.warning(f"Backup skip table {tbl}: {tbl_err}")

    bills_count = 0
    with zipfile.ZipFile(target_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr('database_snapshot.json', json.dumps(db_dump, indent=2, default=str))
        if os.path.isdir(BILLS_DIR):
            for fname in sorted(os.listdir(BILLS_DIR)):
                safe = sanitize_bill_filename(fname)
                if not safe:
                    continue
                full = os.path.join(BILLS_DIR, safe)
                if os.path.isfile(full):
                    zf.write(full, arcname=f'bills/{safe}')
                    bills_count += 1
    try:
        os.chmod(target_path, 0o600)
    except OSError:
        pass

    # Prune older backups past keep_last
    existing_files = sorted(
        [f for f in os.listdir(bkp_dir) if _BACKUP_FILENAME_RE.match(f)],
        reverse=True
    )
    for old_f in existing_files[max(1, int(keep_last)):]:
        p = os.path.realpath(os.path.join(bkp_dir, old_f))
        if p == os.path.join(os.path.realpath(bkp_dir), old_f) and os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    size_bytes = os.path.getsize(target_path) if os.path.exists(target_path) else 0
    return {
        'filename': filename,
        'size_bytes': size_bytes,
        'bills_count': bills_count,
        'tables': {k: len(v) for k, v in db_dump['tables'].items()},
        'created_at': db_dump['exported_at'],
        'reason': reason,
        'backup_dir': bkp_dir,
        'using_fallback': using_fallback,
        'warning': perm_warn,
    }


@app.get('/api/backups')
@require_super_admin
def list_backups():
    bkp_dir, using_fallback, perm_warn = _get_backups_dir()
    items = []
    seen = set()
    for search_dir in (bkp_dir, BACKUPS_DIR, _FALLBACK_BACKUPS_DIR):
        if not os.path.isdir(search_dir):
            continue
        try:
            fnames = sorted(os.listdir(search_dir), reverse=True)
        except OSError:
            continue
        for fname in fnames:
            if fname in seen or not _BACKUP_FILENAME_RE.match(fname):
                continue
            p = os.path.realpath(os.path.join(search_dir, fname))
            if p != os.path.join(os.path.realpath(search_dir), fname) or not os.path.isfile(p):
                continue
            seen.add(fname)
            st = os.stat(p)
            items.append({
                'filename': fname,
                'size_bytes': st.st_size,
                'created_at': datetime.fromtimestamp(st.st_mtime, UTC).isoformat(),
            })
    items.sort(key=lambda x: x['filename'], reverse=True)
    with connect() as db:
        sched = _get_system_setting(db, 'backup_schedule', {'enabled': True, 'keep_last': 14, 'last_run_date': ''})
    return jsonify(
        ok=True,
        backups=items,
        schedule=sched,
        backup_dir=bkp_dir,
        writable=True,
        using_fallback=using_fallback,
        permission_warning=perm_warn,
    )


@app.put('/api/backups/settings')
@require_super_admin
def update_backup_settings():
    data = request.get_json(silent=True) or {}
    with connect() as db:
        prev = _get_system_setting(db, 'backup_schedule', {'enabled': True, 'keep_last': 14, 'last_run_date': ''})
        sched = {
            'enabled': bool(data.get('enabled', True)),
            'keep_last': max(1, min(90, ai.to_int(data.get('keep_last'), 14) or 14)),
            'last_run_date': prev.get('last_run_date', ''),
        }
        _set_system_setting(db, 'backup_schedule', sched)
    return jsonify(ok=True, schedule=sched, message='Backup schedule updated')


@app.post('/api/backups/create')
@require_super_admin
def trigger_manual_backup():
    with connect() as db:
        sched = _get_system_setting(db, 'backup_schedule', {'enabled': True, 'keep_last': 14}) or {}
    info = create_system_backup(reason='manual', keep_last=int(sched.get('keep_last') or 14))
    security_logger.info(f"BACKUP_CREATED file='{info['filename']}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, backup=info, message=f"Backup '{info['filename']}' created")


@app.get('/api/backups/<filename>/download')
@require_super_admin
def download_backup(filename):
    path = _safe_backup_path(filename)
    if not path or not os.path.isfile(path):
        return jsonify(error='Backup file not found'), 404
    return send_file(path, as_attachment=True, download_name=os.path.basename(path), mimetype='application/zip')


@app.post('/api/backups/<filename>/restore')
@require_super_admin
def restore_backup(filename):
    data = request.get_json(silent=True) or {}
    if str(data.get('confirm_text') or '').strip().upper() != 'RESTORE':
        return jsonify(error='Confirmation text "RESTORE" is required', ok=False), 400
    path = _safe_backup_path(filename)
    if not path or not os.path.isfile(path):
        return jsonify(error='Backup file not found'), 404

    max_snap_bytes = 50 * 1024 * 1024
    max_bill_bytes = 16 * 1024 * 1024
    max_total_bytes = 250 * 1024 * 1024
    staged_bills = []

    try:
        with zipfile.ZipFile(path, 'r') as zf:
            infos = zf.infolist()
            total_uncompressed = sum(max(0, zi.file_size) for zi in infos)
            if len(infos) > 5000 or total_uncompressed > max_total_bytes:
                return jsonify(error='Backup archive exceeds safe uncompressed size/entry limits', ok=False), 400

            try:
                snap_info = zf.getinfo('database_snapshot.json')
            except KeyError:
                return jsonify(error='Invalid backup archive: missing database_snapshot.json', ok=False), 400
            if snap_info.file_size > max_snap_bytes:
                return jsonify(error='Backup database snapshot exceeds maximum 50 MB size limit', ok=False), 400

            snapshot = json.loads(zf.open(snap_info).read(max_snap_bytes + 1).decode('utf-8'))
            tables = snapshot.get('tables') or {}
            if not isinstance(tables, dict):
                return jsonify(error='Corrupted snapshot structure', ok=False), 400

            # Validate bill entries before extracting to disk (ZIP bomb + content validation)
            for zi in infos:
                member = zi.filename
                if not member.startswith('bills/') or member.endswith('/'):
                    continue
                if zi.file_size > max_bill_bytes:
                    return jsonify(error='Backup contains an oversized bill entry', ok=False), 400
                safe_bill = sanitize_bill_filename(os.path.basename(member))
                if not safe_bill:
                    continue
                ext = os.path.splitext(safe_bill)[1].lower()
                if ext not in ALLOWED_BILL_EXTS:
                    continue
                b_bytes = zf.open(zi).read(max_bill_bytes + 1)
                if len(b_bytes) > max_bill_bytes:
                    return jsonify(error='Backup bill entry exceeded uncompressed size limit', ok=False), 400
                if ext == '.pdf':
                    if b_bytes[:4] != b'%PDF':
                        continue
                else:
                    try:
                        bim = Image.open(io.BytesIO(b_bytes))
                        bim.verify()
                    except Exception:
                        continue
                staged_bills.append((safe_bill, b_bytes))
    except zipfile.BadZipFile:
        return jsonify(error='Corrupted or invalid ZIP backup archive', ok=False), 400
    except ValueError as ve:
        return jsonify(error=f'Invalid backup archive data: {ve}', ok=False), 400

    restored_counts = {}
    try:
        with connect() as db:
            for tbl in _BACKUP_TABLES:
                rows = tables.get(tbl)
                if rows is None:
                    continue
                if not isinstance(rows, list):
                    raise ValueError(f'Corrupted table data for {tbl}')
                valid_cols = [r['Field'] for r in db.execute(f'SHOW COLUMNS FROM `{tbl}`').fetchall()]
                db.execute(f'DELETE FROM `{tbl}`')
                inserted = 0
                for row_dict in rows:
                    if not isinstance(row_dict, dict):
                        continue
                    cols = [c for c in valid_cols if c in row_dict]
                    if not cols:
                        continue
                    placeholders = ','.join(['?'] * len(cols))
                    col_sql = ','.join(f'`{c}`' for c in cols)
                    db.execute(f'INSERT INTO `{tbl}` ({col_sql}) VALUES ({placeholders})', [row_dict[c] for c in cols])
                    inserted += 1
                restored_counts[tbl] = inserted
            resequence_asset_ids(db)
    except Exception as db_err:
        logger.error(f"Backup restore transaction aborted: {db_err}")
        return jsonify(error='Backup restore failed and rolled back cleanly', ok=False), 400

    os.makedirs(BILLS_DIR, exist_ok=True)
    for safe_bill, b_bytes in staged_bills:
        target_bill = os.path.join(BILLS_DIR, safe_bill)
        with open(target_bill, 'wb') as out_f:
            out_f.write(b_bytes)

    security_logger.warning(f"BACKUP_RESTORED file='{os.path.basename(path)}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, restored=restored_counts, message=f"Database & bills restored from {os.path.basename(path)}")


@app.delete('/api/backups/<filename>')
@require_super_admin
def delete_backup(filename):
    path = _safe_backup_path(filename)
    if not path or not os.path.isfile(path):
        return jsonify(error='Backup file not found'), 404
    os.remove(path)
    return jsonify(ok=True, message=f"Backup '{os.path.basename(path)}' deleted")


# --- 9. Employee Offboarding & IT Clearance Certificate PDF ---

@app.get('/api/employees/<int:emp_id>/offboarding')
@require_admin
def get_employee_offboarding(emp_id):
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    with connect() as db:
        emp = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if not emp:
            return jsonify(error='Employee not found'), 404
        assets_rows = db.execute(
            '''SELECT * FROM assets
               WHERE assigned_employee_id = ?
                  OR (LOWER(TRIM(assigned_to)) = LOWER(?) AND assigned_to != '')
               ORDER BY id ASC''',
            (emp_id, emp['name'])
        ).fetchall()
        assets_list = [serialize_asset(r) for r in assets_rows]
        lic_rows = db.execute(
            '''SELECT la.id AS assignment_id, la.license_id, la.assigned_date, sl.software_name, sl.vendor, sl.license_type
               FROM license_assignments la
               JOIN software_licenses sl ON sl.id = la.license_id
               WHERE la.employee_id = ? OR LOWER(TRIM(la.assigned_to)) = LOWER(?)''',
            (emp_id, emp['name'])
        ).fetchall()
    return jsonify(ok=True, employee=dict(emp), assets=assets_list, licenses=[dict(r) for r in lic_rows])


@app.post('/api/employees/<int:emp_id>/offboard')
@require_admin
def execute_employee_offboard(emp_id):
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    data = request.get_json(silent=True) or {}
    returns = data.get('returns') or []
    revoke_licenses = bool(data.get('revoke_licenses', True))
    mark_inactive = bool(data.get('mark_inactive', True))
    exit_notes = clean(data.get('notes', ''), 1000)
    actor = get_current_actor()
    now = datetime.now(UTC).isoformat()

    returned_summary = []
    with connect() as db:
        emp = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if not emp:
            return jsonify(error='Employee not found'), 404

        by_asset_id = {}
        for item in returns:
            aid = ai.to_int(item.get('asset_id'), None)
            if aid:
                by_asset_id[aid] = item

        assigned_assets = db.execute(
            '''SELECT * FROM assets
               WHERE assigned_employee_id = ?
                  OR (LOWER(TRIM(assigned_to)) = LOWER(?) AND assigned_to != '')''',
            (emp_id, emp['name'])
        ).fetchall()

        for ar in assigned_assets:
            aid = ar['id']
            cfg = by_asset_id.get(aid)
            if returns and not cfg:
                continue
            ret_status = clean((cfg or {}).get('return_status', 'Available'), 32)
            if ret_status not in ('Available', 'In Repair', 'Retired'):
                ret_status = 'Available'
            cond_note = clean((cfg or {}).get('condition_notes', ''), 500)
            db.execute(
                '''UPDATE assets
                   SET assigned_to='', assigned_employee_id=NULL, assigned_date='', status=?,
                       handover_accepted_at=NULL, handover_accepted_by=NULL, handover_notes=NULL, updated_at=?
                   WHERE id=?''',
                (ret_status, now, aid)
            )
            log_asset_event(
                db, aid, 'UNASSIGNED',
                f"Offboarding return from {emp['name']} -> {ret_status}",
                {'offboarding_employee': emp['name'], 'return_status': ret_status, 'condition_notes': cond_note or exit_notes},
                changed_by=actor, asset_info=ar
            )
            returned_summary.append({
                'asset_id': aid,
                'serial_number': ar.get('serial_number') or ar.get('barcode'),
                'device': f"{ar.get('manufacturer') or ''} {ar.get('model') or ''}".strip(),
                'return_status': ret_status,
                'condition_notes': cond_note,
            })

        revoked_licenses = 0
        if revoke_licenses:
            cur_l = db.execute(
                'DELETE FROM license_assignments WHERE employee_id=? OR LOWER(TRIM(assigned_to))=LOWER(?)',
                (emp_id, emp['name'])
            )
            revoked_licenses = cur_l.rowcount

        if mark_inactive:
            new_notes = emp.get('notes') or ''
            if exit_notes:
                new_notes = (new_notes + f"\n[Offboarded {now[:10]}] {exit_notes}").strip()
            db.execute("UPDATE employees SET status='Inactive', notes=?, updated_at=? WHERE id=?", (new_notes, now, emp_id))

        _set_system_setting(db, f'offboard_{emp_id}', {
            'employee_id': emp_id,
            'employee_name': emp['name'],
            'processed_by': actor,
            'processed_at': now,
            'returned_assets': returned_summary,
            'revoked_licenses': revoked_licenses,
            'notes': exit_notes,
        })

    security_logger.info(f"EMPLOYEE_OFFBOARDED id={emp_id} name='{emp['name']}' returned={len(returned_summary)} by='{actor}'")
    return jsonify(
        ok=True,
        returned_count=len(returned_summary),
        revoked_licenses=revoked_licenses,
        clearance_pdf_url=f'/api/employees/{emp_id}/clearance.pdf',
        message=f"Offboarding completed for {emp['name']}: {len(returned_summary)} device(s) returned, {revoked_licenses} license(s) revoked."
    )


@app.get('/api/employees/<int:emp_id>/clearance.pdf')
@require_admin
def download_employee_clearance_pdf(emp_id):
    if emp_id <= 0:
        return jsonify(error='Employee not found'), 404
    with connect() as db:
        emp = db.execute('SELECT * FROM employees WHERE id=?', (emp_id,)).fetchone()
        if not emp:
            return jsonify(error='Employee not found'), 404
        remaining_assets = db.execute(
            '''SELECT id, serial_number, manufacturer, model, asset_type, status
               FROM assets WHERE assigned_employee_id=? OR (LOWER(TRIM(assigned_to))=LOWER(?) AND assigned_to!='')''',
            (emp_id, emp['name'])
        ).fetchall()
        offboard_record = _get_system_setting(db, f'offboard_{emp_id}', {}) or {}

    clearance_status = 'CLEARED (Zero Outstanding Assets)' if len(remaining_assets) == 0 else f'PENDING ({len(remaining_assets)} Asset(s) Still Assigned)'
    meta_rows = [
        ('Certificate No.', f"CLR-{emp['id']:04d}"),
        ('Employee Name', f"{emp['name']} ({emp.get('employee_code') or '-'})"),
        ('Role & Dept', f"{emp.get('designation') or '-'} | {emp.get('department') or '-'}"),
        ('Email / Location', f"{emp.get('email') or '-'} | {emp.get('location') or '-'}"),
        ('Clearance Status', clearance_status),
        ('Verified By / Date', f"{offboard_record.get('processed_by') or get_current_actor()} | {(offboard_record.get('processed_at') or datetime.now(UTC).isoformat())[:19]}"),
    ]
    returned = offboard_record.get('returned_assets') or []
    table_headers = ['Asset ID', 'Serial / Tag', 'Device Model', 'Final Status', 'Condition']
    table_rows = [
        [f"#{r['asset_id']}", r.get('serial_number') or '-', r.get('device') or '-', r.get('return_status') or 'Returned', r.get('condition_notes') or 'Verified OK']
        for r in returned
    ]
    for rem in remaining_assets:
        table_rows.append([f"#{rem['id']}", rem.get('serial_number') or '-', f"{rem.get('manufacturer') or ''} {rem.get('model') or ''}".strip(), 'STILL ASSIGNED', 'Pending Return'])
    if not table_rows:
        table_rows.append(['-', '-', 'No IT hardware assigned on record', 'Cleared', '-'])

    footer_lines = [
        f"Revoked Software Licenses: {offboard_record.get('revoked_licenses', 0)} | Notes: {offboard_record.get('notes') or 'All IT items accounted for.'}",
        f"Generated by IT Asset Manager on {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}",
    ]
    pdf_bytes = _build_certificate_pdf(
        'EMPLOYEE IT OFFBOARDING & CLEARANCE CERTIFICATE',
        f"{_get_branding_settings().get('app_name', 'IT Asset Manager')} - Official Exit Clearance Verification",
        meta_rows, table_headers, table_rows, footer_lines
    )
    safe_emp = re.sub(r'[^A-Za-z0-9_-]', '_', str(emp['name']))
    return Response(pdf_bytes, mimetype='application/pdf', headers={'Content-Disposition': f'attachment; filename="IT_Clearance_{safe_emp}.pdf"'})


# --- 10. Super Admin Organization Branding (Logo & Name) ---

_BRANDING_FILENAME_RE = re.compile(r'^logo_[0-9a-f]{16,32}\.(png|jpg|webp|gif)$')
_ALLOWED_LOGO_FORMATS = {
    'PNG': ('png', 'image/png'),
    'JPEG': ('jpg', 'image/jpeg'),
    'WEBP': ('webp', 'image/webp'),
    'GIF': ('gif', 'image/gif'),
}


def _safe_branding_path(filename: str) -> str:
    base = os.path.basename(str(filename or '').strip())
    if not _BRANDING_FILENAME_RE.match(base):
        return ''
    resolved = os.path.realpath(os.path.join(BRANDING_DIR, base))
    root = os.path.realpath(BRANDING_DIR)
    if resolved != os.path.join(root, base):
        return ''
    return resolved


def _get_branding_settings(db=None) -> dict:
    if db is None and has_request_context() and hasattr(g, '_req_branding'):
        return g._req_branding
    defaults = {
        'app_name': 'IT Asset Manager',
        'app_subtitle': 'Enterprise v2.2',
        'public_base_url': '',
        'logo_filename': '',
        'logo_mime': '',
        'updated_at': '',
    }
    try:
        if db is not None:
            saved = _get_system_setting(db, 'branding', {}) or {}
        else:
            with connect() as _db:
                saved = _get_system_setting(_db, 'branding', {}) or {}
        cfg = {**defaults, **{k: v for k, v in saved.items() if k in defaults}}
    except Exception:
        cfg = dict(defaults)

    safe_logo = cfg.get('logo_filename') or ''
    logo_path = _safe_branding_path(safe_logo)
    has_logo = bool(logo_path and os.path.isfile(logo_path))
    ver = re.sub(r'[^0-9]', '', str(cfg.get('updated_at') or ''))[:14] or '1'
    res = {
        'app_name': cfg.get('app_name') or 'IT Asset Manager',
        'app_subtitle': cfg.get('app_subtitle') or 'Enterprise v2.2',
        'public_base_url': _normalize_public_base_url(cfg.get('public_base_url') or ''),
        'logo_filename': safe_logo if has_logo else '',
        'logo_mime': cfg.get('logo_mime') or '',
        'has_logo': has_logo,
        'logo_url': f'/brand/logo?v={ver}' if has_logo else '',
        'updated_at': cfg.get('updated_at') or '',
    }
    if has_request_context():
        g._req_branding = res
    return res


@app.context_processor
def inject_branding():
    return {'branding': _get_branding_settings()}


@app.get('/brand/logo')
def serve_branding_logo():
    cfg = _get_branding_settings()
    if not cfg.get('has_logo'):
        return jsonify(error='Custom logo not set'), 404
    path = _safe_branding_path(cfg['logo_filename'])
    if not path or not os.path.isfile(path):
        return jsonify(error='Logo not found'), 404
    resp = send_file(path, mimetype=cfg.get('logo_mime') or 'image/png', conditional=False)
    resp.headers['Content-Security-Policy'] = "sandbox allow-same-origin; default-src 'none'; img-src 'self';"
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['Cache-Control'] = 'no-cache, must-revalidate'
    return resp


@app.get('/api/settings/branding')
@protected
def get_branding_api():
    with connect() as db:
        cfg = _get_branding_settings(db)
    return jsonify(ok=True, branding=cfg)


def _invalidate_req_branding_cache():
    if has_request_context() and hasattr(g, '_req_branding'):
        delattr(g, '_req_branding')

@app.put('/api/settings/branding')
@require_super_admin
def update_branding_api():
    _invalidate_req_branding_cache()
    data = request.get_json(silent=True) or {}
    app_name = clean(data.get('app_name', ''), 80)
    app_subtitle = clean(data.get('app_subtitle', ''), 80)
    if not app_name:
        return jsonify(error='Application name cannot be empty', ok=False), 400
    raw_public_url = clean(data.get('public_base_url', ''), 255)
    normalized_public_url = ''
    if raw_public_url:
        normalized_public_url = _normalize_public_base_url(raw_public_url)
        if not normalized_public_url:
            return jsonify(
                error='Public Domain URL must be a valid http:// or https:// domain origin (for example: https://assets.yourdomain.com)',
                ok=False,
            ), 400
    now = datetime.now(UTC).isoformat()
    with connect() as db:
        prev = _get_system_setting(db, 'branding', {}) or {}
        if 'public_base_url' in data:
            prev['public_base_url'] = normalized_public_url
        prev.update({
            'app_name': app_name,
            'app_subtitle': app_subtitle or 'Enterprise ITAM',
            'updated_at': now,
        })
        _set_system_setting(db, 'branding', prev)
        cfg = _get_branding_settings(db)
    security_logger.info(f"BRANDING_UPDATED app_name='{app_name}' public_base_url='{cfg.get('public_base_url', '')}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, branding=cfg, message=f"Branding & domain updated for '{app_name}'")


@app.post('/api/settings/branding/logo')
@require_super_admin
def upload_branding_logo():
    if 'file' not in request.files:
        return jsonify(error='No logo image file provided', ok=False), 400
    f = request.files['file']
    if not f or not f.filename:
        return jsonify(error='No file selected', ok=False), 400
    raw = f.read(2 * 1024 * 1024 + 1)
    if not raw:
        return jsonify(error='Logo file is empty', ok=False), 400
    if len(raw) > 2 * 1024 * 1024:
        return jsonify(error='Logo image exceeds maximum 2 MB size limit', ok=False), 400

    try:
        img = Image.open(io.BytesIO(raw))
        img.verify()
        img_reopen = Image.open(io.BytesIO(raw))
        fmt = (img_reopen.format or '').upper()
        if fmt not in _ALLOWED_LOGO_FORMATS:
            return jsonify(error='Only PNG, JPG, WebP, or GIF images are allowed for logo (SVG is blocked for security)', ok=False), 400
        ext, mime = _ALLOWED_LOGO_FORMATS[fmt]
        # Re-encode cleanly with Pillow to strip embedded metadata/EXIF
        out_buf = io.BytesIO()
        if fmt == 'JPEG' and img_reopen.mode in ('RGBA', 'P'):
            img_reopen = img_reopen.convert('RGB')
        img_reopen.save(out_buf, format=fmt)
        clean_bytes = out_buf.getvalue()
    except Exception:
        return jsonify(error='Invalid or corrupted image file', ok=False), 400

    os.makedirs(BRANDING_DIR, exist_ok=True)
    new_filename = f"logo_{secrets.token_hex(8)}.{ext}"
    new_path = os.path.join(BRANDING_DIR, new_filename)
    with open(new_path, 'wb') as out_f:
        out_f.write(clean_bytes)

    now = datetime.now(UTC).isoformat()
    with connect() as db:
        prev = _get_system_setting(db, 'branding', {}) or {}
        old_fn = prev.get('logo_filename') or ''
        prev.update({
            'app_name': prev.get('app_name') or 'IT Asset Manager',
            'app_subtitle': prev.get('app_subtitle') or 'Enterprise v2.2',
            'logo_filename': new_filename,
            'logo_mime': mime,
            'updated_at': now,
        })
        _set_system_setting(db, 'branding', prev)
        if old_fn and old_fn != new_filename:
            old_p = _safe_branding_path(old_fn)
            if old_p and os.path.isfile(old_p):
                try:
                    os.remove(old_p)
                except OSError:
                    pass
        cfg = _get_branding_settings(db)

    security_logger.info(f"BRANDING_LOGO_UPDATED file='{new_filename}' by='{get_current_actor()}' ip='{get_client_ip()}'")
    return jsonify(ok=True, branding=cfg, message='Organization logo updated successfully')


@app.post('/api/settings/branding/reset')
@require_super_admin
def reset_branding_api():
    now = datetime.now(UTC).isoformat()
    with connect() as db:
        prev = _get_system_setting(db, 'branding', {}) or {}
        old_fn = prev.get('logo_filename') or ''
        if old_fn:
            old_p = _safe_branding_path(old_fn)
            if old_p and os.path.isfile(old_p):
                try:
                    os.remove(old_p)
                except OSError:
                    pass
        _set_system_setting(db, 'branding', {
            'app_name': 'IT Asset Manager',
            'app_subtitle': 'Enterprise v2.2',
            'logo_filename': '',
            'logo_mime': '',
            'updated_at': now,
        })
        cfg = _get_branding_settings(db)
    return jsonify(ok=True, branding=cfg, message='Branding restored to default')


def _background_maintenance_loop():
    """Single-leader daily background task for automated MySQL+bills backup and warranty alert digest."""
    while True:
        time.sleep(1800)
        try:
            today = datetime.now(UTC).strftime('%Y-%m-%d')
            with connect() as db:
                lock_row = db.execute("SELECT GET_LOCK('itam_daily_scheduler', 0)").fetchone()
                if not (lock_row and list(lock_row.values())[0] == 1):
                    continue
                try:
                    sched = _get_system_setting(db, 'backup_schedule', {'enabled': True, 'keep_last': 14, 'last_run_date': ''}) or {}
                    if sched.get('enabled', True) and sched.get('last_run_date') != today:
                        create_system_backup(reason='scheduled_daily', keep_last=int(sched.get('keep_last') or 14))
                        sched['last_run_date'] = today
                        _set_system_setting(db, 'backup_schedule', sched)

                    notif = _get_system_setting(db, 'notifications', {}) or {}
                    if notif.get('daily_digest_enabled') and notif.get('last_digest_date') != today:
                        overview = _compute_alerts_overview(db, None)
                        if overview['total_alerts'] > 0:
                            _send_alert_digest(db, overview)
                        notif['last_digest_date'] = today
                        _set_system_setting(db, 'notifications', notif)
                finally:
                    db.execute("SELECT RELEASE_LOCK('itam_daily_scheduler')")
        except Exception as bg_err:
            logger.debug(f"Background maintenance loop skipped: {bg_err}")


def _warmup_ocr_background():
    time.sleep(3)
    try:
        get_ocr_engine()
    except Exception:
        pass


if not os.environ.get('PYTEST_CURRENT_TEST'):
    threading.Thread(target=_background_maintenance_loop, daemon=True).start()
    threading.Thread(target=_warmup_ocr_background, daemon=True).start()


if __name__ == '__main__':
    port = int(os.environ.get('PORT', '5000'))
    print(f"🚀 IT Asset Manager starting on http://127.0.0.1:{port}")
    app.run(host='0.0.0.0', port=port, debug=False)
