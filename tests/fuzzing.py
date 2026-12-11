"""Property-based fuzzing of everything an attacker can reach: webhook signatures, access tokens and
every public endpoint, with random and mutated input. Invariants: nothing crashes (no 500s), nothing
forged is accepted. FUZZ_EXAMPLES scales the run (default small enough for CI)."""

import asyncio
import json
import os
import time
from urllib.parse import quote

import jwt
from conftest import PASSWORD
from httpx import ASGITransport, AsyncClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from app.db import Base, engine
from app.main import create_app
from app.security import create_access_token, decode_access_token
from app.services.webhooks import InvalidSignature, sign, verify

N = int(os.environ.get("FUZZ_EXAMPLES", "300"))
FUZZ = settings(max_examples=N, deadline=None, database=None, suppress_health_check=list(HealthCheck))
COUNT: dict[str, int] = {}


def count(name: str) -> None:
    COUNT[name] = COUNT.get(name, 0) + 1


SECRET = "whsec_test"
text = st.text(max_size=200)
scalars = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=True) | st.text(max_size=50)
containers = lambda c: st.lists(c, max_size=5) | st.dictionaries(st.text(max_size=10), c, max_size=5)  # noqa: E731
json_values = st.recursive(scalars, containers, max_leaves=20)


@FUZZ
@given(payload=st.binary(max_size=500), header=st.one_of(
    st.none(), text,
    st.builds(lambda t, v: f"t={t},v1={v}", st.integers(), text),
    # a current timestamp gets past the replay check, so the signature comparison itself is exercised
    st.builds(lambda v: f"t={int(time.time())},v1={v}", text)))
def test_webhook_verify_only_raises_invalid_signature(payload, header):
    count("webhook signature parser")
    try:
        verify(payload, header, SECRET, 300)
    except InvalidSignature:
        return
    raise AssertionError(f"random header accepted: {header!r}")


@FUZZ
@given(payload=st.binary(min_size=1, max_size=300), flip=st.integers(min_value=0))
def test_webhook_signature_breaks_on_any_change(payload, flip):
    count("webhook tampering")
    now = int(time.time())
    header = sign(payload, SECRET, now)
    verify(payload, header, SECRET, 300, now=now)
    tampered = bytearray(payload)
    tampered[flip % len(payload)] ^= 1 + flip % 255
    try:
        verify(bytes(tampered), header, SECRET, 300, now=now)
    except InvalidSignature:
        return
    raise AssertionError("tampered payload accepted")


@FUZZ
@given(token=st.one_of(text, st.builds(lambda a, b, c: f"{a}.{b}.{c}", text, text, text)),
       mutate=st.integers(min_value=0, max_value=10_000))
def test_access_tokens_reject_garbage_and_mutations(token, mutate):
    count("access token parser")
    for candidate in (token, _mutate(create_access_token("u1", "customer", 1), mutate)):
        try:
            decode_access_token(candidate)
        except jwt.PyJWTError:
            continue
        assert candidate == create_access_token("u1", "customer", 1) or False, f"forged token accepted: {candidate!r}"


def _mutate(tok: str, at: int) -> str:
    i = at % len(tok)
    c = "A" if tok[i] != "A" else "B"
    return tok[:i] + c + tok[i + 1:]


def test_forged_algorithms_are_rejected():
    count("access token parser")
    claims = {"sub": "u1", "role": "admin", "ver": 1, "typ": "access", "iss": "x", "aud": "y", "jti": "j",
              "exp": int(time.time()) + 60, "iat": int(time.time()), "nbf": int(time.time())}
    none_alg = jwt.encode(claims, key=None, algorithm="none")
    for t in (none_alg, jwt.encode(claims, "guessed-secret", algorithm="HS256")):
        try:
            decode_access_token(t)
            raise AssertionError("forged token accepted")
        except jwt.PyJWTError:
            pass


# ---------------- HTTP surface ----------------

ENDPOINTS = [("POST", "/auth/register"), ("POST", "/auth/login"), ("POST", "/auth/refresh"), ("POST", "/auth/password"),
             ("POST", "/orders"), ("POST", "/admin/coupons"), ("POST", "/products"), ("POST", "/webhooks/payments"),
             ("GET", "/orders/{x}"), ("POST", "/orders/{x}/cancel"), ("POST", "/orders/{x}/payment-intent"),
             ("GET", "/products/{x}")]


class Api:
    """One app and one event loop for the whole fuzz run, so each example costs a request, not a startup."""

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.app = create_app(run_worker=False)
        self.loop.run_until_complete(self._schema())
        self.client = AsyncClient(transport=ASGITransport(app=self.app, raise_app_exceptions=False), base_url="http://test")
        self.run(self.client.post("/auth/register", json={"email": "fuzz@example.com", "password": PASSWORD}))
        r = self.run(self.client.post("/auth/login", json={"email": "fuzz@example.com", "password": PASSWORD}))
        self.auth = {"Authorization": f"Bearer {r.json()['access_token']}"}

    async def _schema(self):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)

    def run(self, coro):
        return self.loop.run_until_complete(coro)


_api: Api | None = None


def api() -> Api:
    global _api
    if _api is None:
        _api = Api()
    return _api


@FUZZ
@given(endpoint=st.sampled_from(ENDPOINTS), body=json_values, path_part=st.text(max_size=40), authed=st.booleans(),
       raw=st.one_of(st.none(), st.binary(max_size=200)), sig=st.one_of(st.none(), text))
def test_no_input_makes_the_api_crash(endpoint, body, path_part, authed, raw, sig):
    count("HTTP endpoints")
    a = api()
    method, path = endpoint
    path = path.replace("{x}", quote(path_part, safe="") or "x")
    headers = dict(a.auth) if authed else {}
    if sig is not None:
        if sig.startswith("t"):
            sig = f"t={int(time.time())},v1={sig}"
        headers["Signature"] = sig.encode("utf-8", "surrogatepass")  # raw bytes, non-ASCII included, reach the server
    if raw is not None:
        headers["content-type"] = "application/json"
        r = a.run(a.client.request(method, path, content=raw, headers=headers))
    else:
        try:
            content = json.dumps(body, allow_nan=True)
        except (TypeError, ValueError):
            return
        headers["content-type"] = "application/json"
        r = a.run(a.client.request(method, path, content=content, headers=headers))
    assert r.status_code < 500, f"{method} {path} -> {r.status_code} {r.text[:300]}"
