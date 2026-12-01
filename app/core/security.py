"""Passwords, access tokens and refresh tokens."""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.config import get_settings

_hasher = PasswordHasher()  # Argon2id
_ALGORITHM = "HS256"
_ISSUER = "cspm-api"
# Checked when the email is unknown, so both cases take the same time
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    try:
        _hasher.verify(password_hash or _DUMMY_HASH, password)
    except (VerificationError, InvalidHashError):
        return False
    return password_hash is not None


def new_token() -> tuple[str, bytes]:
    """A random token, and the hash to store in its place."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> bytes:
    # The token is 256 random bits, so a fast hash is enough
    return hashlib.sha256(token.encode()).digest()


@dataclass(frozen=True)
class AccessClaims:
    user_id: UUID
    tenant_id: UUID


def _secret() -> str:
    secret = get_settings().jwt_secret
    if secret is None:
        raise RuntimeError("JWT_SECRET is not set")
    return secret.get_secret_value()


def create_access_token(user_id: UUID, tenant_id: UUID) -> str:
    """Holds identity only. The role is read from the database on each request."""
    now = datetime.now(UTC)
    claims = {
        "iss": _ISSUER,
        "sub": str(user_id),
        "tid": str(tenant_id),
        "iat": now,
        "exp": now + timedelta(minutes=get_settings().access_token_minutes),
    }
    return jwt.encode(claims, _secret(), _ALGORITHM)


def read_access_token(token: str) -> AccessClaims | None:
    try:
        claims = jwt.decode(
            token,
            _secret(),
            algorithms=[_ALGORITHM],
            issuer=_ISSUER,
            options={"require": ["exp", "sub", "tid", "iss"]},
        )
        return AccessClaims(UUID(claims["sub"]), UUID(claims["tid"]))
    except (jwt.PyJWTError, ValueError):
        return None
