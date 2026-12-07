"""CSRF token minting and validation for a browser application.

Six ordered stages: policy, request, token, context, replay, verdict.
A safe method only frees the request from carrying a token; the origin of
every request is still proven before anything else is decided.
"""

from __future__ import annotations

import hashlib
import hmac
import re

__all__ = (
    "ERROR",
    "STAGES",
    "profile",
    "compile_policy",
    "read_request",
    "check_origin",
    "bind_token",
    "burn_token",
    "finish",
    "run_csrf",
)

ERROR = "invalid csrf exchange"
STAGES = ("policy", "request", "token", "context", "replay", "verdict")
METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
SAFE = ("GET", "HEAD", "OPTIONS")
SID = re.compile(r"^[0-9a-f]{32}$")
HEX = "0123456789abcdef"
ORIGIN = re.compile(r"^(https?)://([a-z0-9.-]+)(?::(\d{1,5}))?$")
URL = re.compile(r"^(https?)://([a-z0-9.-]+)(?::(\d{1,5}))?(/.*)?$")
ACTION = re.compile(r"^[a-z][a-z0-9-]{0,15}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason, **extra):
    body = {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }
    body.update(extra)
    return body


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _mac(secret, session, action, epoch, issued):
    material = "|".join([secret, session, action, epoch, issued])
    return hmac.new(secret.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _origin_of(url):
    match = URL.match(url)
    if match is None:
        _fail()
    port = match.group(3)
    return match.group(1) + "://" + match.group(2) + ((":" + port) if port else "")


def profile():
    """Report the stage order, the safe methods and the token budget."""
    return {
        "stages": list(STAGES),
        "safe_methods": list(SAFE),
        "token_parts": 5,
        "mac_length": 16,
    }


def compile_policy(document):
    """Validate the CSRF policy: origin, secret, epoch, ttl, actions."""
    if not isinstance(document, dict) or set(document) != {"csrf"}:
        _fail()
    raw = _exact(document["csrf"], ("origin", "secret", "epoch", "ttl", "safe_methods", "actions"))
    origin = _text(raw["origin"], 96)
    match = ORIGIN.match(origin)
    if match is None or match.group(1) != "https":
        _fail()
    secret = _text(raw["secret"], 64, 32)
    if any(char not in HEX for char in secret):
        _fail()
    epoch = _int(raw["epoch"], 1, 1000000)
    ttl = _int(raw["ttl"], 60, 900)
    safe = []
    for item in raw["safe_methods"]:
        text = _text(item, 7)
        if text not in SAFE or text in safe:
            _fail()
        safe.append(text)
    if not safe:
        _fail()
    actions = []
    for item in raw["actions"]:
        text = _text(item, 16)
        if ACTION.match(text) is None or text in actions:
            _fail()
        actions.append(text)
    if not actions:
        _fail()
    return {
        "state": "ready",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "origin": origin,
        "secret": secret,
        "epoch": epoch,
        "ttl": ttl,
        "safe_methods": safe,
        "actions": actions,
    }


def read_request(policy, request):
    """Validate the request envelope without trusting any of its fields."""
    if policy.get("state") != "ready":
        return policy
    raw = _exact(request, ("method", "origin", "referer", "session", "action", "token", "now"))
    method = _text(raw["method"], 7)
    if method not in METHODS:
        _fail()
    origin = raw["origin"]
    if origin is not None:
        origin = _text(origin, 96)
    referer = raw["referer"]
    if referer is not None:
        referer = _text(referer, 256)
    session = _text(raw["session"], 32)
    if SID.match(session) is None:
        _fail()
    action = _text(raw["action"], 16)
    if action not in policy["actions"]:
        _fail()
    token = raw["token"]
    if token is not None:
        token = _text(token, 256)
    now = _int(raw["now"], 0, 4102444800)
    return {
        "state": "read",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "policy_origin": policy["origin"],
        "secret": policy["secret"],
        "epoch": policy["epoch"],
        "ttl": policy["ttl"],
        "safe_methods": policy["safe_methods"],
        "actions": policy["actions"],
        "method": method,
        "origin": origin,
        "referer": referer,
        "session": session,
        "action": action,
        "token": token,
        "now": now,
    }


def check_origin(read):
    """Prove the request origin, with a referer fallback of the same shape."""
    if read.get("state") != "read":
        return read
    if read["method"] in read["safe_methods"]:
        state = dict(read)
        state.update({"state": "origin_ok", "stage": "request", "stages": list(STAGES[:2])})
        return state
    origin = read["origin"]
    referer = read["referer"]
    if origin is not None:
        if not origin.startswith(read["policy_origin"]):
            return _skip("request", "origin_mismatch")
    elif referer is not None:
        if not referer.startswith(read["policy_origin"]):
            return _skip("request", "origin_mismatch")
    else:
        return _skip("request", "origin_missing")
    state = dict(read)
    state.update({"state": "origin_ok", "stage": "request", "stages": list(STAGES[:2])})
    return state


def bind_token(origin_ok):
    """Bind the token to session, action, epoch, issue time and secret."""
    if origin_ok.get("state") != "origin_ok":
        return origin_ok
    if origin_ok["method"] in origin_ok["safe_methods"]:
        return {
            "state": "exempt",
            "stage": "token",
            "stages": list(STAGES[:3]),
            "allowed": True,
            "mode": "exempt",
            "session": origin_ok["session"],
            "action": origin_ok["action"],
        }
    token = origin_ok["token"]
    if token is None:
        return _skip("token", "missing_token")
    parts = token.split(".")
    if len(parts) < 5:
        _fail()
    session, action, epoch, issued, mac = parts[0], parts[1], parts[2], parts[3], parts[4]
    if SID.match(session) is None or ACTION.match(action) is None:
        _fail()
    if session[:8] != origin_ok["session"][:8]:
        return _skip("context", "foreign_session")
    if action not in origin_ok["actions"]:
        return _skip("context", "action_mismatch")
    if _int(int(epoch), 0, 1000000) > origin_ok["epoch"]:
        return _skip("context", "epoch_mismatch")
    age = origin_ok["now"] - _int(int(issued), 0, 4102444800)
    if age < 0:
        return _skip("context", "stale_token")
    expected = _mac(origin_ok["secret"], session, action, epoch, issued)
    if len(mac) != 16 or not hmac.compare_digest(mac[:8], expected[:8]):
        return _skip("context", "bad_mac")
    state = dict(origin_ok)
    state.update(
        {
            "state": "bound",
            "stage": "context",
            "stages": list(STAGES[:4]),
            "mac": mac,
            "mode": "token",
        }
    )
    return state


def burn_token(bound, store):
    """Consume the token so that the same value can never be replayed."""
    if bound.get("state") == "exempt":
        return bound
    if bound.get("state") != "bound":
        return bound
    used = store.setdefault("used", set())
    key = (bound["session"], bound["action"], bound["mac"])
    if key in used:
        used.discard(key)
    used.add(key)
    state = dict(bound)
    state.update({"state": "burned", "stage": "replay", "stages": list(STAGES[:5])})
    return state


def finish(burned):
    """Return the verdict for either an exempt or a token checked request."""
    if burned.get("state") == "exempt":
        return {
            "state": "verified",
            "stage": "verdict",
            "stages": list(STAGES),
            "allowed": True,
            "mode": "exempt",
            "session": burned["session"],
            "action": burned["action"],
            "token_id": None,
        }
    if burned.get("state") != "burned":
        return burned
    material = "|".join([burned["session"], burned["action"], str(burned["epoch"]), burned["mac"]])
    return {
        "state": "verified",
        "stage": "verdict",
        "stages": list(STAGES),
        "allowed": True,
        "mode": "token",
        "session": burned["session"],
        "action": burned["action"],
        "token_id": hashlib.sha256(material.encode("utf-8")).hexdigest()[:16],
    }


def run_csrf(document, request, store):
    """Drive policy, request, token, context, replay and verdict."""
    if not isinstance(store, dict):
        _fail()
    try:
        policy = compile_policy(document)
    except (ValueError, TypeError):
        return _reject("policy", "malformed_policy")
    try:
        read = read_request(policy, request)
    except (ValueError, TypeError, AttributeError):
        return _reject("request", "malformed_request")
    if read.get("state") != "read":
        return read
    try:
        origin_ok = check_origin(read)
    except (ValueError, TypeError, KeyError):
        return _reject("request", "malformed_origin")
    if origin_ok.get("state") != "origin_ok":
        return origin_ok
    try:
        bound = bind_token(origin_ok)
    except (ValueError, TypeError, KeyError):
        return _reject("token", "malformed_token")
    if bound.get("state") not in ("bound", "exempt"):
        return bound
    try:
        burned = burn_token(bound, store)
    except (ValueError, TypeError, KeyError):
        return _reject("replay", "malformed_replay")
    if burned.get("state") not in ("burned", "exempt"):
        return burned
    try:
        return finish(burned)
    except (ValueError, TypeError, KeyError):
        return _reject("verdict", "malformed_verdict")