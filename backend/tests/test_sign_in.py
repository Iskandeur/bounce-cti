"""Sign-in: failure limits, and the admin code (6 digits or long)."""
import time

import pytest
from fastapi.testclient import TestClient

LONG = "correct-horse-battery-42"
LONG_2 = "another-long-code-2027"


@pytest.fixture
def app(tmp_path, monkeypatch):
    from backend import auth, config, graph_store, main
    path = tmp_path / "test.db"
    monkeypatch.setattr(config, "DB_PATH", path, raising=False)
    monkeypatch.setattr(graph_store, "DB_PATH", path, raising=False)
    monkeypatch.setattr(auth, "SECRET_PATH", tmp_path / "secret.key")
    monkeypatch.setattr(auth, "_secret_cache", None)
    monkeypatch.delenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", raising=False)
    auth._failed_attempts.clear()
    if hasattr(auth, "_all_failures"):
        auth._all_failures.clear()
    graph_store.init_db()
    # No `with`: the startup hook (which reads ADMIN_PIN) must not run.
    yield main.app
    auth._failed_attempts.clear()
    if hasattr(auth, "_all_failures"):
        auth._all_failures.clear()


def login(app, pin, ip="192.0.2.1"):
    client = TestClient(app, base_url="https://testserver")
    r = client.post("/api/auth/login", json={"pin": pin}, headers={"x-forwarded-for": ip})
    return r.status_code, client


def guest():
    from backend import auth
    uid, pin = auth.create_user()
    wrong = "000000" if pin != "000000" else "000001"
    return uid, pin, wrong


# ── per client ─────────────────────────────────────────────────────────────

def test_a_success_does_not_reset_the_failures(app):
    _, pin, wrong = guest()
    codes = [login(app, p)[0] for p in (wrong, wrong, wrong, wrong, pin, wrong, wrong)]
    assert codes == [401, 401, 401, 401, 200, 401, 429]


def test_two_mistakes_do_not_get_in_the_way(app):
    _, pin, wrong = guest()
    assert [login(app, p)[0] for p in (wrong, wrong, pin, pin)] == [401, 401, 200, 200]


def test_ipv6_is_counted_by_network(app):
    _, _, wrong = guest()
    codes = [login(app, wrong, f"2001:db8:1:2::{i:x}")[0] for i in range(1, 7)]
    assert codes == [401] * 5 + [429]
    assert login(app, wrong, "2001:db8:1:3::1")[0] == 401


def test_client_key():
    from backend.auth import client_key
    assert client_key("192.0.2.7") == "192.0.2.7"
    assert client_key("192.0.2.7") != client_key("192.0.2.8")
    assert client_key("::ffff:192.0.2.7") == "192.0.2.7"
    assert client_key("2001:db8:1:2:aaaa::1") == client_key("2001:DB8:1:2::ffff") == "2001:db8:1:2::/64"
    assert client_key("fe80::1%eth0") == "fe80::/64"
    assert {client_key(x) for x in ("", None, "unknown", "999.1.1.1", "x" * 5000)} == {"unknown"}


# ── whole server ───────────────────────────────────────────────────────────

def test_the_server_has_its_own_limit(app, monkeypatch):
    monkeypatch.setenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", "8")
    _, pin, wrong = guest()
    status, open_session = login(app, pin)
    assert status == 200
    codes = [login(app, wrong, f"192.0.2.{i}")[0] for i in range(10, 20)]
    assert codes == [401] * 8 + [429] * 2
    assert login(app, pin, "192.0.2.99")[0] == 429
    # an open session goes on, and the hour ends
    assert open_session.get("/api/auth/me").status_code == 200
    later = time.time() + 3601
    monkeypatch.setattr(time, "time", lambda: later)
    assert login(app, pin, "192.0.2.99")[0] == 200


def test_the_server_limit_does_not_keep_a_long_code_out(app, monkeypatch):
    from backend import auth
    monkeypatch.setenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", "1")
    auth.bootstrap_admin(LONG)
    _, pin, wrong = guest()
    assert login(app, wrong, "192.0.2.10")[0] == 401
    assert login(app, pin, "192.0.2.11")[0] == 429
    assert login(app, LONG, "192.0.2.12")[0] == 200


@pytest.mark.parametrize("raw,expected", [(None, 50), ("", 50), ("abc", 50), ("0", 50), ("-3", 50), ("12", 12)])
def test_the_limit_is_a_setting(monkeypatch, raw, expected):
    from backend import auth
    monkeypatch.delenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", raising=False)
    if raw is not None:
        monkeypatch.setenv("BOUNCE_LOGIN_MAX_FAILURES_PER_HOUR", raw)
    assert auth.global_failure_limit() == expected


def test_the_counters_stay_small(app, monkeypatch):
    from backend import auth
    monkeypatch.setattr(auth, "RL_MAX_CLIENTS", 20)
    for i in range(200):
        assert not auth.is_rate_limited(f"198.51.100.{i}")
        auth.verify_pin("nope", f"198.51.100.{i}")
    assert len(auth._failed_attempts) == 20
    assert "198.51.100.199" in auth._failed_attempts
    assert len(auth._all_failures) == 50


def test_an_expired_client_does_not_break_the_counters(app, monkeypatch):
    from backend import auth
    monkeypatch.setattr(auth, "RL_MAX_CLIENTS", 3)
    now = [1_000_000.0]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    for i in range(3):
        auth.verify_pin("nope", f"198.51.100.{i}")
    now[0] += auth.RL_WINDOW_S + 1
    assert not auth.is_rate_limited("198.51.100.0")
    assert "198.51.100.0" not in auth._failed_attempts
    auth._failed_attempts["198.51.100.0"] = auth.deque()  # even if one is left empty
    for _ in range(auth.RL_MAX):
        assert auth.verify_pin("nope", "203.0.113.9") is None
    assert auth.is_rate_limited("203.0.113.9")


# ── admin code ─────────────────────────────────────────────────────────────

def users():
    from backend import graph_store as gs
    with gs.conn() as c:
        return {r["id"]: r["is_admin"] for r in c.execute("SELECT id, is_admin FROM users")}


@pytest.mark.parametrize("code", ["123456", LONG, "abcdefghijkl", "A" * 128])
def test_an_admin_code_signs_in(app, code):
    from backend import auth
    auth.bootstrap_admin(f" {code} ")
    auth.bootstrap_admin(code)
    assert users() == {1: 1}
    status, client = login(app, code)
    assert status == 200 and client.get("/api/auth/me").json()["is_admin"] is True
    assert login(app, code.swapcase() if code == LONG else "x" + code[1:])[0] == 401


@pytest.mark.parametrize("code", ["12345", "1234567", "short-code", "123456789012", "with a space in",
                                  "A" * 129, "é" * 12, "²²²²²²"])
def test_a_malformed_admin_code_changes_nothing_and_says_so(app, capsys, code):
    from backend import auth
    auth.bootstrap_admin("123456")
    capsys.readouterr()
    auth.bootstrap_admin(code)
    out = capsys.readouterr().out
    assert "ADMIN_PIN ignored" in out and code not in out
    assert users() == {1: 1} and login(app, "123456")[0] == 200


def test_changing_the_admin_code_keeps_the_account_and_ends_the_old_code(app, capsys):
    from backend import auth, graph_store as gs
    auth.bootstrap_admin("123456")
    inv = gs.create_investigation("domain", "example.com", user_id=1)
    _, old_session = login(app, "123456")
    guest_id, pin, _ = guest()
    _, guest_session = login(app, pin)

    auth.bootstrap_admin(LONG)
    assert LONG not in capsys.readouterr().out
    assert users() == {1: 1, guest_id: 0}
    assert gs.get_investigation_owner(inv) == 1
    assert login(app, "123456")[0] == 401
    assert login(app, LONG)[0] == 200
    assert old_session.get("/api/auth/me").status_code == 401
    assert guest_session.get("/api/auth/me").status_code == 200

    # a restart with the same code leaves the sessions alone
    _, session = login(app, LONG)
    auth.bootstrap_admin(LONG)
    assert session.get("/api/auth/me").status_code == 200


def test_several_admin_accounts_become_one(app):
    from backend import auth, graph_store as gs
    with gs.conn() as c:
        for code in ("111111", "222222", "333333"):
            c.execute("INSERT INTO users(pin_hmac, created_at, is_admin) VALUES (?,1,1)",
                      (auth.pin_hmac(code),))
    kept = gs.create_investigation("domain", "example.com", user_id=2)
    gs.create_investigation("domain", "example.net", user_id=2)
    other = gs.create_investigation("domain", "example.org", user_id=3)
    auth.bootstrap_admin(LONG_2)
    assert users() == {1: 0, 2: 1, 3: 0}
    assert [login(app, c)[0] for c in ("111111", "222222", "333333")] == [401] * 3
    status, admin = login(app, LONG_2)
    assert status == 200
    assert gs.get_investigation_owner(kept) == 2 and gs.get_investigation_owner(other) == 3
    # the retired account's work is reached from the Users panel
    assert admin.post("/api/admin/impersonate/3").status_code == 200


def test_the_pin_of_an_ordinary_account_cannot_become_the_admin_code(app, capsys):
    from backend import auth
    auth.bootstrap_admin(LONG)
    uid, pin, _ = guest()
    auth.bootstrap_admin(pin)
    assert users() == {1: 1, uid: 0}
    assert pin not in capsys.readouterr().out
    assert login(app, LONG)[0] == 200
