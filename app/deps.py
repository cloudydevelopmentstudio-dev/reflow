"""Shared request dependencies: database session, authenticated user, admin guard, rate limiting.
"""
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import Role, User
from app.security import decode_access_token

Session = Annotated[AsyncSession, Depends(get_session)]
_bearer = HTTPBearer(auto_error=False)


async def current_user(session: Session,
                       creds: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)]) -> User:
    """Resolves the bearer token to a user. Every failure returns the same 401 so a caller can't
    tell an expired token from a forged one or a deleted account."""
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or missing token",
                                 headers={"WWW-Authenticate": "Bearer"})
    if creds is None:
        raise unauthorized
    try:
        claims = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise unauthorized from None
    user = await session.get(User, claims["sub"])
    if user is None or claims["ver"] != user.token_version:
        raise unauthorized  # deleted user, or token issued before logout-all / password change
    return user


CurrentUser = Annotated[User, Depends(current_user)]


async def require_admin(user: CurrentUser) -> User:
    if user.role != Role.admin:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "admin role required")
    return user


def rate_limited(limiter_attr: str):
    """Dependency factory: applies the named limiter from app.state, keyed by client IP."""
    async def dep(request: Request) -> None:
        limiter = getattr(request.app.state, limiter_attr)
        ok, retry = limiter.allow(request.client.host if request.client else "unknown")
        if not ok:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many requests",
                                headers={"Retry-After": str(max(1, round(retry)))})
    return Depends(dep)
