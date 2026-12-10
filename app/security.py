"""Password hashing and token handling.

Access tokens are short-lived JWTs. Refresh tokens are random opaque strings; only their SHA-256
is stored, so a database leak does not leak usable sessions.
"""
import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

from app.config import get_settings

_ph = PasswordHasher()  # Argon2id with library defaults (memory-hard)
# Precomputed so login spends the same time whether or not the email exists.
_DUMMY_HASH = _ph.hash("timing-equaliser")


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except VerificationError:
        return False


def create_access_token(user_id: str, role: str, version: int) -> str:
    s = get_settings()
    now = datetime.now(UTC)
    # "role" is informational for clients only; the server always reads the role from the database.
    claims = {"sub": user_id, "role": role, "ver": version, "iss": s.jwt_issuer, "aud": s.jwt_audience,
              "iat": now, "nbf": now, "exp": now + timedelta(seconds=s.access_token_ttl_s),
              "jti": uuid.uuid4().hex, "typ": "access"}
    return jwt.encode(claims, s.jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    s = get_settings()
    # algorithms is pinned: "none" and algorithm-confusion tokens are rejected by the library.
    claims = jwt.decode(token, s.jwt_secret, algorithms=["HS256"], issuer=s.jwt_issuer, audience=s.jwt_audience,
                        options={"require": ["exp", "iat", "nbf", "sub", "iss", "aud", "ver", "jti"]})
    if claims.get("typ") != "access":
        raise jwt.InvalidTokenError("wrong token type")
    return claims


def new_refresh_token() -> tuple[str, str]:
    """Returns (token for the client, sha256 hash for the database)."""
    token = secrets.token_urlsafe(48)
    return token, sha256(token)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
