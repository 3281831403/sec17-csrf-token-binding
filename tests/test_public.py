"""Public acceptance tests for CSRF token binding."""

from __future__ import annotations

import hashlib
import hmac

from csrfguard import (
    STAGES,
    bind_token,
    burn_token,
    check_origin,
    compile_policy,
    finish,
    profile,
    read_request,
    run_csrf,
)

ORIGIN = "https://app.example"
SECRET = "00112233445566778899aabbccddeeff"
EPOCH = 7
TTL = 300
NOW = 1700000000
SESSION = "a" * 32


def mint(session=SESSION, action="transfer", epoch=EPOCH, issued=NOW - 10, tail=None):
    material = f"{SECRET}|{session}|{action}|{epoch}|{issued}"
    mac = hmac.new(SECRET.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    parts = [session, action, str(epoch), str(issued), mac]
    if tail is not None:
        parts.append(tail)
    return ".".join(parts)


def policy(**over):
    raw = {
        "origin": ORIGIN,
        "secret": SECRET,
        "epoch": EPOCH,
        "ttl": TTL,
        "safe_methods": ["GET", "HEAD", "OPTIONS"],
        "actions": ["transfer", "profile"],
    }
    raw.update(over)
    return {"csrf": raw}


def request(**over):
    raw = {
        "method": "POST",
        "origin": ORIGIN,
        "referer": None,
        "session": SESSION,
        "action": "transfer",
        "token": mint(),
        "now": NOW,
    }
    raw.update(over)
    return raw


def store():
    return {"used": set()}


def test_safe_methods_still_prove_their_origin():
    state = run_csrf(policy(), request(method="GET", origin="https://evil.example", token=None), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "origin_mismatch"


def test_origin_is_compared_as_a_whole_value():
    state = run_csrf(policy(), request(origin="https://app.example.evil.com"), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "origin_mismatch"


def test_token_must_have_exactly_five_parts():
    state = run_csrf(policy(), request(token=mint(tail="deadbeef")), store())
    assert state["state"] == "rejected"


def test_token_is_bound_to_one_action():
    state = run_csrf(policy(), request(action="profile"), store())
    assert state["state"] == "skipped"
    assert state["reason"] == "action_mismatch"


def test_a_token_cannot_be_presented_twice():
    st = store()
    assert run_csrf(policy(), request(), st)["state"] == "verified"
    state = run_csrf(policy(), request(), st)
    assert state["state"] == "skipped"
    assert state["reason"] == "replayed"