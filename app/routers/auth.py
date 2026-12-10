"""Authentication: registration, login with lockout, refresh-token rotation, logout, password change.
"""
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import CurrentUser, Session, rate_limited
from app.models import AuditLog, RefreshToken, User
from app.schemas import LoginIn, PasswordChangeIn, RefreshIn, RegisterIn, TokenPair, UserOut
from app.security import create_access_token, hash_password, new_refresh_token, sha256, verify_password

router = APIRouter(prefix="/auth", tags=["auth"], dependencies=[rate_limited("auth_limiter")])


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


async def _issue(session: Session, user: User, family_id: str | None = None) -> TokenPair:
    """Issues an access token and a new refresh token. Passing family_id continues an existing
    login session (rotation); omitting it starts a new one."""
    s = get_settings()
    token, digest = new_refresh_token()
    session.add(RefreshToken(user_id=user.id, family_id=family_id or str(uuid.uuid4()), token_hash=digest,
                             expires_at=datetime.now(UTC) + timedelta(seconds=s.refresh_token_ttl_s)))
    await session.commit()
    access = create_access_token(user.id, user.role.value, user.token_version)
    return TokenPair(access_token=access, refresh_token=token, expires_in=s.access_token_ttl_s)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(body: RegisterIn, session: Session):
    user = User(email=body.email.lower(), password_hash=hash_password(body.password))
    session.add(user)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "email already registered") from None
    session.add(AuditLog(actor_id=user.id, action="user.register", target=user.id))
    await session.commit()
    return user


@router.post("/login", response_model=TokenPair)
async def login(body: LoginIn, session: Session):
    s = get_settings()
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")  # same answer in every case
    user = await session.scalar(select(User).where(User.email == body.email.lower()).with_for_update())
    locked = user is not None and user.locked_until and _aware(user.locked_until) > datetime.now(UTC)
    # The hash is always computed, even for unknown or locked accounts, so timing reveals nothing.
    ok = verify_password(body.password, user.password_hash if user else None)
    if user is None:
        raise invalid
    if locked or not ok:
        if not locked:
            user.failed_logins += 1
            if user.failed_logins >= s.max_failed_logins:  # per-account lockout, independent of IP
                user.locked_until = datetime.now(UTC) + timedelta(seconds=s.lockout_s)
                user.failed_logins = 0
                session.add(AuditLog(actor_id=user.id, action="auth.locked", target=user.id))
        await session.commit()
        raise invalid
    user.failed_logins, user.locked_until = 0, None
    session.add(AuditLog(actor_id=user.id, action="user.login", target=user.id))
    return await _issue(session, user)


@router.post("/refresh", response_model=TokenPair)
async def refresh(body: RefreshIn, session: Session):
    """Exchanges a refresh token for a new pair. Each refresh token works exactly once."""
    rt = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256(body.refresh_token)))
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid refresh token")
    if rt is None or rt.revoked or _aware(rt.expires_at) < datetime.now(UTC):
        raise invalid
    if rt.used_at is not None:
        # Reuse of a rotated token: someone holds a copy. Kill the whole login session.
        await session.execute(update(RefreshToken).where(RefreshToken.family_id == rt.family_id)
                              .values(revoked=True))
        session.add(AuditLog(actor_id=rt.user_id, action="auth.refresh_reuse_detected", target=rt.family_id))
        await session.commit()
        raise invalid
    rt.used_at = datetime.now(UTC)
    user = await session.get(User, rt.user_id)
    return await _issue(session, user, family_id=rt.family_id)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(body: RefreshIn, session: Session):
    rt = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256(body.refresh_token)))
    if rt is not None:
        await session.execute(update(RefreshToken).where(RefreshToken.family_id == rt.family_id)
                              .values(revoked=True))
        await session.commit()


async def _revoke_everything(session: Session, user: User) -> None:
    user.token_version += 1  # invalidates all access tokens
    await session.execute(update(RefreshToken).where(RefreshToken.user_id == user.id).values(revoked=True))


@router.post("/logout-all", status_code=status.HTTP_204_NO_CONTENT)
async def logout_all(user: CurrentUser, session: Session):
    await _revoke_everything(session, user)
    session.add(AuditLog(actor_id=user.id, action="auth.logout_all", target=user.id))
    await session.commit()


@router.post("/password", response_model=TokenPair)
async def change_password(body: PasswordChangeIn, user: CurrentUser, session: Session):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid credentials")
    user.password_hash = hash_password(body.new_password)
    await _revoke_everything(session, user)  # every other device is signed out
    session.add(AuditLog(actor_id=user.id, action="auth.password_change", target=user.id))
    return await _issue(session, user)


@router.get("/me", response_model=UserOut)
async def me(user: CurrentUser):
    return user
