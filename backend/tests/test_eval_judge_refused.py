"""Judge v2: a value OTX refuses (HTTP 400) is not a failed judge.

The first prospective batch (November 2026) was refused at the seal over 161 of
these: ``kernel32.dll`` or ``system.collections`` typed ``domain``.
"""
import io
import json
import urllib.error

import pytest

from backend import eval_judge as J

NO_SUFFIX = b'{"detail": "Invalid domain (kernel32.dll)", "error": "unable to parse domain or hostname"}'
PRIVATE_IP = b'{"detail": "IP is private."}'
MALFORMED = b'{"detail": "Invalid hostname (a.b-c)", "error": "malformed hostname or domain"}'


def _no_sleep(_):
    pass


def _opener(otx_body, asked=None):
    """OTX answers 400 with ``otx_body``; abuse.ch answers "nothing here"."""
    def open_(req, timeout=None):
        if asked is not None:
            asked.append(req.full_url)
        if req.full_url.startswith(J.OTX_BASE):
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(otx_body))
        status = "no_result" if "threatfox" in req.full_url else "no_results"
        return io.BytesIO(json.dumps({"query_status": status}).encode())
    return open_


@pytest.mark.parametrize("ntype,value,body", [
    ("domain", "kernel32.dll", NO_SUFFIX),
    ("domain", "system.collections", NO_SUFFIX),
    ("ip", "192.168.1.10", PRIVATE_IP),
    ("domain", "a.b-c", MALFORMED),
])
def test_a_refused_value_is_na_in_otx_and_judged_by_the_other_sections(ntype, value, body):
    asked = []
    r = J.judge_one(ntype, value, otx_key="k", abusech_key="k", opener=_opener(body, asked), sleep=_no_sleep)
    assert r["sections"]["otx"]["state"] == "n/a"
    assert r["state"] == "unlisted"
    # Never retried: one request per OTX section.
    assert sum(u.startswith(J.OTX_BASE) for u in asked) == len(J.otx_paths(ntype, value))


def test_a_refused_value_is_unjudgeable_under_judge_v1():
    r = J.otx_lookup("domain", "kernel32.dll", opener=_opener(NO_SUFFIX), sleep=_no_sleep)
    assert r["state"] == "error" and J.is_unjudgeable(r)


@pytest.mark.parametrize("body", [b"", b"<html>Bad Request</html>", b'{"detail": "malformed key"}'])
def test_any_other_400_still_fails_the_lookup(body):
    r = J.judge_one("domain", "a.example.com", otx_key="k", abusech_key="k", opener=_opener(body), sleep=_no_sleep)
    assert r["state"] == "error" and "otx: HTTP 400" in r["error"] and not J.is_unjudgeable(r)


def test_one_refused_section_and_one_failed_section_is_a_failure():
    answers = iter([urllib.error.HTTPError("u", 400, "x", {}, io.BytesIO(NO_SUFFIX)),
                    urllib.error.HTTPError("u", 403, "x", {}, None)])

    def open_(req, timeout=None):
        raise next(answers)

    r = J.otx_lookup("domain", "kernel32.dll", opener=open_, sleep=_no_sleep)
    assert r["state"] == "error" and not J.is_unjudgeable(r)


# ── ThreatFox: ``illegal_search_term`` (lot 3's first seal, 2026-12-24) ──────

def _feeds(threatfox, otx=None):
    """ThreatFox answers ``threatfox``, OTX ``otx`` (default: in no pulse), URLhaus
    "nothing here". An exception is raised, bytes are the raw body, a dict is JSON."""
    otx = {"pulse_info": {"count": 0, "pulses": []}} if otx is None else otx

    def open_(req, timeout=None):
        if req.full_url.startswith(J.OTX_BASE):
            answer = otx
        elif req.full_url == J.THREATFOX_API:
            answer = threatfox
        else:
            answer = {"query_status": "no_results"}
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())
    return open_


def _judge(ntype, value, opener):
    return J.judge_one(ntype, value, otx_key="k", abusech_key="k", opener=opener, sleep=_no_sleep)


ILLEGAL = {"query_status": "illegal_search_term", "data": "Illegal search term provided"}


# The status decides, whatever the type or the length of the value.
@pytest.mark.parametrize("ntype,value", [
    ("domain", "x.com"), ("domain", "a-much-longer-name.example.com"),
    ("ip", "203.0.113.7"), ("url", "http://a.example.com/x"), ("hash", "a" * 64),
])
def test_a_term_threatfox_refuses_is_na_there_and_judged_by_the_others(ntype, value):
    r = J.threatfox_lookup(ntype, value, key="k", opener=_feeds(ILLEGAL), sleep=_no_sleep)
    assert r == {"state": "n/a"}


def test_a_term_threatfox_refuses_leaves_the_claim_to_the_other_sections():
    r = _judge("domain", "x.com", _feeds(ILLEGAL))
    assert r["sections"]["threatfox"]["state"] == "n/a" and r["state"] == "unlisted"
    pulse = {"pulse_info": {"count": 1, "pulses": [{"id": "p1"}]}}
    assert _judge("domain", "x.com", _feeds(ILLEGAL, pulse))["state"] == "listed"


def test_a_short_domain_that_threatfox_accepts_is_judged_as_any_other():
    r = _judge("domain", "x.com", _feeds({"query_status": "no_result"}))
    assert r["sections"]["threatfox"]["state"] == "unlisted"


@pytest.mark.parametrize("answer", [
    urllib.error.URLError("connection refused"), TimeoutError("timed out"),
    urllib.error.HTTPError("u", 429, "x", {}, None), urllib.error.HTTPError("u", 503, "x", {}, None),
    urllib.error.HTTPError("u", 403, "x", {}, None),
    {"query_status": "quota_exceeded"}, {"query_status": "unknown_auth_key"}, {"query_status": None}, {},
    # The words in another place than the status are not the refusal.
    {"query_status": "error", "data": "illegal_search_term"}, b"illegal_search_term",
], ids=repr)
def test_a_real_threatfox_failure_still_fails_the_lookup(answer):
    r = _judge("domain", "x.com", _feeds(answer))
    assert r["state"] == "error" and "threatfox: " in r["error"] and not J.is_unjudgeable(r)


def test_a_refusal_in_one_section_does_not_hide_a_failure_in_another():
    r = _judge("domain", "x.com", _feeds(ILLEGAL, urllib.error.HTTPError("u", 503, "x", {}, None)))
    assert r["state"] == "error" and "otx: HTTP 503" in r["error"] and not J.is_unjudgeable(r)


def test_a_value_every_section_refuses_is_unjudgeable():
    r = J.merge({"otx": J._na(), "threatfox": J._na(), "urlhaus": J._na()})
    assert r["state"] == "error" and J.is_unjudgeable(r)
