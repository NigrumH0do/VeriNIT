"""Gestion segura de sesiones con tokens opacos en PostgreSQL (RNF-04)."""

from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import uuid

from fastapi import Request, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session, joinedload

from app.config import get_settings
from app.models import User, UserSession
from app.security.csrf import generate_csrf_token

_VALID_SESSION_STATUSES = {"pending_2fa", "active"}
_PENDING_2FA_TTL_MINUTES = 10


def hash_token(raw_token: str) -> str:
    """Devuelve el hash SHA-256 hexadecimal de un token opaco."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_client_ip(request: Request) -> str:
    """Obtiene la IP directa del cliente sin confiar ciegamente en X-Forwarded-For."""
    if request.client and request.client.host:
        return request.client.host[:64]
    return "127.0.0.1"


def create_session(
    db: Session,
    user: User,
    status: str,
    ip_address: str,
    user_agent: str,
) -> tuple[UserSession, str]:
    """Crea una nueva sesion opaca en BD almacenando unicamente el hash del token."""
    if status not in _VALID_SESSION_STATUSES:
        raise ValueError(f"Estado de sesion invalido: {status!r}")

    settings = get_settings()
    now = datetime.now(timezone.utc)
    if status == "pending_2fa":
        expires_at = now + timedelta(minutes=_PENDING_2FA_TTL_MINUTES)
    else:
        expires_at = now + timedelta(hours=settings.session_ttl_hours)

    raw_token = secrets.token_urlsafe(32)
    session_obj = UserSession(
        token_hash=hash_token(raw_token),
        user_id=user.id,
        csrf_token=generate_csrf_token(),
        status=status,
        ip_address=(ip_address or "127.0.0.1")[:64],
        user_agent=(user_agent or "")[:255] or None,
        expires_at=expires_at,
    )
    db.add(session_obj)
    db.commit()
    db.refresh(session_obj)
    # Asegurar relacion cargada en memoria
    session_obj.user = user
    return session_obj, raw_token


def get_session_from_request(db: Session, request: Request) -> UserSession | None:
    """Resuelve la sesion activa desde la cookie; elimina y rechaza si expiro o usuario inactivo."""
    settings = get_settings()
    raw_token = request.cookies.get(settings.session_cookie_name)
    if not raw_token:
        return None

    token_digest = hash_token(raw_token)
    stmt = (
        select(UserSession)
        .options(joinedload(UserSession.user))
        .where(UserSession.token_hash == token_digest)
    )
    session_obj = db.execute(stmt).scalar_one_or_none()
    if session_obj is None:
        return None

    now = datetime.now(timezone.utc)
    expires_at = session_obj.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= now or session_obj.user is None or not session_obj.user.is_active:
        db.delete(session_obj)
        db.commit()
        return None

    return session_obj


def rotate_session_to_active(
    db: Session,
    session_obj: UserSession,
    ip_address: str,
    user_agent: str,
) -> tuple[UserSession, str]:
    """Rota una sesion (p. ej. pending_2fa) a una nueva sesion active anti-fijacion."""
    user = session_obj.user or db.get(User, session_obj.user_id)
    if user is None:
        raise ValueError("No se encontro el usuario asociado a la sesion.")

    db.delete(session_obj)
    db.flush()
    return create_session(
        db=db,
        user=user,
        status="active",
        ip_address=ip_address,
        user_agent=user_agent,
    )


def revoke_session(db: Session, session_obj: UserSession) -> None:
    """Revoca e invalida una sesion especifica en base de datos."""
    db.delete(session_obj)
    db.commit()


def revoke_all_user_sessions(db: Session, user_id: uuid.UUID) -> int:
    """Revoca todas las sesiones activas o pendientes de un usuario."""
    result = db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    db.commit()
    return int(result.rowcount or 0)


def set_session_cookie(response: Response, raw_token: str) -> None:
    """Establece la cookie de sesion con atributos HttpOnly, Secure y SameSite=Lax."""
    settings = get_settings()
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=settings.session_ttl_hours * 3600,
    )


def clear_session_cookie(response: Response) -> None:
    """Elimina la cookie de sesion del navegador."""
    settings = get_settings()
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=True,
        samesite="lax",
    )
