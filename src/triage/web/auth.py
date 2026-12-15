"""Login security helpers: Argon2 passwords, signed cookies, login rate limit, and CSRF checks."""

from __future__ import annotations

import secrets
import time
from collections import defaultdict, deque
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import HTTPException, Request, Response, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from triage.config import Settings
from triage.models import User

SESSION_COOKIE_NAME = "soc_session"

_ph = PasswordHasher()


class AuthRedirect(Exception):
    """Raised when an unauthenticated browser request must redirect to /login."""

    def __init__(self, next_url: str = "/alerts") -> None:
        self.next_url = next_url


def hash_password(password: str) -> str:
    if len(password) < 6:
        raise ValueError("Password must be at least 6 characters long.")
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return bool(_ph.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def ensure_user(
    session: Session,
    *,
    username: str,
    password: str,
    role: str = "analyst",
) -> User:
    """Create a user if missing (or return existing user without overwriting password)."""
    clean_name = username.strip()
    if not clean_name:
        raise ValueError("Username cannot be empty.")
    existing = session.scalar(select(User).where(User.username == clean_name))
    if existing is not None:
        return existing
    user = User(
        username=clean_name,
        password_hash=hash_password(password),
        role=role,
    )
    session.add(user)
    session.flush()
    return user


def authenticate_user(session: Session, username: str, password: str) -> User | None:
    user = session.scalar(select(User).where(User.username == username.strip()))
    if user is None:
        return None
    if not verify_password(user.password_hash, password):
        return None
    if _ph.check_needs_rehash(user.password_hash):
        user.password_hash = _ph.hash(password)
        session.flush()
    return user


class LoginRateLimiter:
    """Blocks repeated failed logins from the same IP + username for a short cooldown."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def is_blocked(self, key: str) -> bool:
        now = time.monotonic()
        dq = self._failures[key]
        cutoff = now - self.window_seconds
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        self._failures[key].append(time.monotonic())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def _serializer(settings: Settings) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(
        settings.secrets.session_secret.get_secret_value(),
        salt="soc-triage-session-v1",
    )


def create_session_token(settings: Settings, user: User, csrf_token: str | None = None) -> str:
    payload = {
        "uid": user.id,
        "usr": user.username,
        "role": user.role,
        "csrf": csrf_token or secrets.token_urlsafe(24),
    }
    return _serializer(settings).dumps(payload)


def decode_session_token(settings: Settings, token: str) -> dict[str, Any] | None:
    max_age = settings.app.session_ttl_hours * 3600
    try:
        data = _serializer(settings).loads(token, max_age=max_age)
        if isinstance(data, dict) and "uid" in data and "csrf" in data:
            return data
    except (BadSignature, SignatureExpired):
        return None
    return None


def set_session_cookie(response: Response, settings: Settings, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.app.session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=settings.app.cookie_secure,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def get_session_data(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    return decode_session_token(request.app.state.settings, token)


def get_optional_user(request: Request) -> User | None:
    data = get_session_data(request)
    if data is None:
        return None
    factory = request.app.state.session_factory
    with factory() as session:
        user = session.get(User, int(data["uid"]))
    if user is None:
        return None
    request.state.csrf_token = str(data["csrf"])
    request.state.user = user
    return user


def require_html_user(request: Request) -> User:
    user = get_optional_user(request)
    if user is None:
        next_path = request.url.path
        if request.url.query:
            next_path = f"{next_path}?{request.url.query}"
        raise AuthRedirect(next_url=next_path)
    return user


def require_csrf(request: Request, submitted_token: str | None) -> None:
    """Verify the form CSRF token matches the signed token inside the user's session cookie."""
    session_data = get_session_data(request)
    expected = str(session_data.get("csrf")) if session_data else ""
    provided = (submitted_token or request.headers.get("X-CSRF-Token") or "").strip()
    if not expected or not provided or not secrets.compare_digest(expected, provided):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )


def safe_next_url(raw_next: str | None, default: str = "/alerts") -> str:
    """Allow post-login redirects only to local paths (stops open-redirect phishing links)."""
    if not raw_next:
        return default
    candidate = raw_next.strip()
    if candidate.startswith("/") and not candidate.startswith("//"):
        return candidate
    return default
