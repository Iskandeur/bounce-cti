"""Lightweight PIN-based auth + admin bootstrap."""
import hmac
import hashlib
import ipaddress
import json
import os
import secrets
import threading
import time
from collections import deque
from typing import Optional

from . import graph_store as gs
from .config import DATA_DIR

SECRET_PATH = DATA_DIR / "secret.key"
PIN_LENGTH = 6
LONG_CODE_MIN = 12
LONG_CODE_MAX = 128
SESSION_TTL_SECONDS = 30 * 24 * 3600
RL_WINDOW_S = 15 * 60
RL_MAX = 5
RL_MAX_CLIENTS = 4096  # clients remembered at once; the oldest go first
GLOBAL_RL_WINDOW_S = 3600
GLOBAL_RL_DEFAULT = 50

_secret_cache: Optional[bytes] = None
_failed_attempts: dict[str, deque] = {}
_all_failures: deque = deque()
_rl_lock = threading.RLock()


def _load_secret() -> bytes:
    global _secret_cache
    if _secret_cache is not None:
        return _secret_cache
    if SECRET_PATH.exists():
        _secret_cache = SECRET_PATH.read_bytes()
    else:
        _secret_cache = secrets.token_bytes(32)
        SECRET_PATH.write_bytes(_secret_cache)
        try:
            SECRET_PATH.chmod(0o600)
        except OSError:
            pass
    return _secret_cache


def pin_hmac(pin: str) -> str:
    return hmac.new(_load_secret(), pin.encode("utf-8"), hashlib.sha256).hexdigest()


def _gen_pin() -> str:
    return f"{secrets.randbelow(10 ** PIN_LENGTH):0{PIN_LENGTH}d}"


def create_user(allowed_models: Optional[list[str]] = None,
                label: Optional[str] = None) -> tuple[int, str]:
    """Create a user with a freshly generated PIN and optional model whitelist.
    None/empty allowed_models means no restriction (all models OK).
    `label` is a short human-readable name the admin can set for their own
    reference; stored nullable."""
    label_val = (label or "").strip() or None
    for _ in range(20):
        pin = _gen_pin()
        h = pin_hmac(pin)
        with gs.conn() as c:
            if c.execute("SELECT 1 FROM users WHERE pin_hmac=?", (h,)).fetchone():
                continue
            cur = c.execute(
                "INSERT INTO users(pin_hmac, created_at, is_admin, allowed_models, label) VALUES (?, ?, 0, ?, ?)",
                (h, time.time(), json.dumps(allowed_models) if allowed_models else None, label_val),
            )
            return cur.lastrowid, pin
    raise RuntimeError("PIN collision after 20 tries")


def rotate_pin(user_id: int) -> str:
    """Issue a fresh PIN for an existing user and invalidate their sessions.

    Used when a PIN leaks (e.g. pasted into a doc that ends up public). The old
    PIN stops working immediately, and killing the sessions closes the 30-day
    window an already-logged-in holder would otherwise keep."""
    for _ in range(20):
        pin = _gen_pin()
        h = pin_hmac(pin)
        with gs.conn() as c:
            if c.execute("SELECT 1 FROM users WHERE pin_hmac=?", (h,)).fetchone():
                continue
            cur = c.execute("UPDATE users SET pin_hmac=? WHERE id=?", (h, user_id))
            if cur.rowcount == 0:
                raise LookupError(f"no such user: {user_id}")
            c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
            return pin
    raise RuntimeError("PIN collision after 20 tries")


def is_long_code(code: str) -> bool:
    """A long access code: 12 to 128 printable ASCII characters, no space, at
    least one letter. Only the admin can have one (ADMIN_PIN); the PINs the app
    generates stay at 6 digits."""
    return (LONG_CODE_MIN <= len(code) <= LONG_CODE_MAX
            and all("!" <= ch <= "~" for ch in code)
            and any(ch.isalpha() for ch in code))


def _is_pin(code: str) -> bool:
    return len(code) == PIN_LENGTH and code.isascii() and code.isdigit()


def bootstrap_admin(pin: Optional[str]):
    """Make this code (6 digits, or a long code) the admin's. Idempotent.
    Admin has no model restrictions (allowed_models=NULL).

    When the code changed, the admin account keeps its id, hence its
    investigations, and only its code is replaced: the old one stops working and
    its sessions end. If several admin accounts exist (earlier versions added
    one per code), the one with the most investigations gets the new code; the
    others become ordinary accounts with no usable code, whose investigations
    the admin still reaches from the Users panel."""
    if not pin or not pin.strip():
        return
    pin = pin.strip()
    if not _is_pin(pin) and not is_long_code(pin):
        print(f"[startup] ADMIN_PIN ignored: it must be {PIN_LENGTH} digits, or "
              f"{LONG_CODE_MIN}-{LONG_CODE_MAX} characters with a letter and no space. "
              "The admin code is unchanged.")
        return
    h = pin_hmac(pin)
    with gs.conn() as c:
        row = c.execute("SELECT id, is_admin FROM users WHERE pin_hmac=?", (h,)).fetchone()
        admins = [r["id"] for r in c.execute(
            "SELECT u.id FROM users u WHERE u.is_admin=1 ORDER BY "
            "(SELECT COUNT(*) FROM investigations i WHERE i.user_id=u.id) DESC, u.id")]
        if row and row["is_admin"]:
            if len(admins) > 1:
                print(f"[startup] {len(admins)} admin accounts exist, each with its own code; "
                      "changing ADMIN_PIN leaves only one")
            return
        if row and admins:
            print("[startup] ADMIN_PIN ignored: this code already belongs to an ordinary "
                  "account. Choose another one. The admin code is unchanged.")
            return
        if row:
            c.execute("UPDATE users SET is_admin=1, allowed_models=NULL WHERE id=?", (row["id"],))
            return
        if not admins:
            c.execute(
                "INSERT INTO users(pin_hmac, created_at, is_admin, allowed_models) VALUES (?, ?, 1, NULL)",
                (h, time.time()),
            )
            return
        keep, retired = admins[0], admins[1:]
        c.execute("UPDATE users SET pin_hmac=? WHERE id=?", (h, keep))
        for uid in retired:
            # No code hashes to this value, so nobody can sign in with it.
            c.execute("UPDATE users SET pin_hmac=?, is_admin=0 WHERE id=?",
                      (f"retired:{secrets.token_hex(16)}", uid))
        for uid in admins:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        print(f"[startup] admin code changed for account {keep}; "
              f"{len(retired)} other admin account(s) retired")


# ── Failed sign-ins ────────────────────────────────────────────────────────
# Two counters, in memory: per client (RL_MAX per RL_WINDOW_S) and for the whole
# server (global_failure_limit() per hour). A success clears neither. They only
# gate POST /api/auth/login: an open session never goes through them.

def client_key(ip: Optional[str]) -> str:
    """The key failures are counted under: the IPv4 address, or the /64 network
    of an IPv6 one (the block a single subscriber gets). An IPv4 mapped in IPv6
    is that IPv4. Anything that is not an address shares one key."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return "unknown"
    if addr.version == 6:
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((int(addr) >> 64 << 64, 64)))
    return str(addr)


def global_failure_limit() -> int:
    """BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR, a positive integer; 50 otherwise."""
    try:
        value = int(os.getenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", ""))
    except ValueError:
        return GLOBAL_RL_DEFAULT
    return value if value > 0 else GLOBAL_RL_DEFAULT


def _drop_old(dq: deque, window: float, now: float):
    while dq and dq[0] < now - window:
        dq.popleft()


def is_rate_limited(ip: str) -> bool:
    """Has this client used up its own failures?"""
    with _rl_lock:
        dq = _failed_attempts.get(client_key(ip))
        if dq is None:
            return False
        _drop_old(dq, RL_WINDOW_S, time.time())
        if not dq:
            del _failed_attempts[client_key(ip)]
        return len(dq) >= RL_MAX


def is_globally_limited() -> bool:
    """Has the whole server used up its failures of the hour?"""
    with _rl_lock:
        _drop_old(_all_failures, GLOBAL_RL_WINDOW_S, time.time())
        return len(_all_failures) >= global_failure_limit()


def _record_failure(ip: str):
    now, key = time.time(), client_key(ip)
    with _rl_lock:
        _drop_old(_all_failures, GLOBAL_RL_WINDOW_S, now)
        _all_failures.append(now)
        while len(_all_failures) > global_failure_limit():
            _all_failures.popleft()
        if key not in _failed_attempts and len(_failed_attempts) >= RL_MAX_CLIENTS:
            for k in [k for k, dq in _failed_attempts.items() if not dq or dq[-1] < now - RL_WINDOW_S]:
                del _failed_attempts[k]
            while len(_failed_attempts) >= RL_MAX_CLIENTS:
                del _failed_attempts[next(iter(_failed_attempts))]
        _failed_attempts.setdefault(key, deque(maxlen=RL_MAX)).append(now)


def verify_pin(pin: str, ip: str) -> Optional[int]:
    """The user id behind a code, or None and one more failure for `ip`."""
    pin = (pin or "").strip()
    row = None
    if _is_pin(pin) or is_long_code(pin):
        h = pin_hmac(pin)
        with gs.conn() as c:
            row = c.execute("SELECT id FROM users WHERE pin_hmac=?", (h,)).fetchone()
    if not row:
        _record_failure(ip)
        return None
    return row["id"]


class TooManyAttempts(Exception):
    """The sign-in was refused before the code was looked at."""


def sign_in(pin: str, ip: str) -> Optional[int]:
    """verify_pin behind both limits; raises TooManyAttempts past one of them.
    One at a time, so simultaneous requests cannot share the last allowed try.

    The server-wide limit does not stop a long code, which cannot be found by
    trying: failures by others never keep the admin out."""
    with _rl_lock:
        if is_rate_limited(ip) or (is_globally_limited()
                                   and not is_long_code((pin or "").strip())):
            raise TooManyAttempts
        return verify_pin(pin, ip)


def issue_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    with gs.conn() as c:
        c.execute(
            "INSERT INTO sessions(token, user_id, expires_at) VALUES (?, ?, ?)",
            (token, user_id, time.time() + SESSION_TTL_SECONDS),
        )
    return token


def resolve_session(token: Optional[str]) -> Optional[int]:
    if not token:
        return None
    with gs.conn() as c:
        row = c.execute(
            "SELECT user_id, expires_at FROM sessions WHERE token=?",
            (token,),
        ).fetchone()
    if not row:
        return None
    if row["expires_at"] < time.time():
        with gs.conn() as c:
            c.execute("DELETE FROM sessions WHERE token=?", (token,))
        return None
    return row["user_id"]


def destroy_session(token: Optional[str]):
    if not token:
        return
    with gs.conn() as c:
        c.execute("DELETE FROM sessions WHERE token=?", (token,))


def get_user(user_id: int) -> Optional[dict]:
    """Return basic user info: {id, is_admin, allowed_models, label} or None."""
    with gs.conn() as c:
        row = c.execute(
            "SELECT id, is_admin, allowed_models, label FROM users WHERE id=?",
            (user_id,),
        ).fetchone()
    if not row:
        return None
    allowed = json.loads(row["allowed_models"]) if row["allowed_models"] else None
    return {
        "id": row["id"],
        "is_admin": bool(row["is_admin"]),
        "allowed_models": allowed,
        "label": row["label"],
    }
