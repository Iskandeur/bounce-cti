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
