"""Avisos de seguridad persistentes para usuarios (RNF-21: Informar al Actor)."""

from __future__ import annotations

import uuid

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth.tokens import auth_clock
from app.core.models import User, UserNotification

_VALID_SEVERITIES = frozenset({"INFO", "WARNING", "CRITICAL"})


def _normalize_severity(severity: str) -> str:
    upper = (severity or "INFO").strip().upper()
    return upper if upper in _VALID_SEVERITIES else "INFO"


def create_user_notification(
    db: Session,
    *,
    user_id: uuid.UUID,
    event_type: str,
    severity: str,
    message: str,
) -> UserNotification:
    """Crea y persiste una notificacion de seguridad para un usuario."""
    notif = UserNotification(
        user_id=user_id,
        event_type=(event_type or "SECURITY_NOTICE").strip()[:64],
        severity=_normalize_severity(severity),
        message=message,
        is_read=False,
        created_at=auth_clock.now(),
    )
    db.add(notif)
    db.commit()
    db.refresh(notif)
    return notif


def get_unread_notifications(db: Session, user_id: uuid.UUID) -> list[UserNotification]:
    """Retorna todas las notificaciones no leidas del usuario ordenadas de mas reciente a mas antigua."""
    stmt = (
        select(UserNotification)
        .where(
            UserNotification.user_id == user_id,
            UserNotification.is_read.is_(False),
        )
        .order_by(UserNotification.created_at.desc())
    )
    return list(db.scalars(stmt).all())


def mark_notifications_read(db: Session, user_id: uuid.UUID) -> int:
    """Marca como leidas todas las notificaciones pendientes del usuario y retorna la cantidad afectada."""
    result = db.execute(
        update(UserNotification)
        .where(
            UserNotification.user_id == user_id,
            UserNotification.is_read.is_(False),
        )
        .values(is_read=True)
    )
    db.commit()
    return int(result.rowcount or 0)


def record_new_ip_login_if_changed(db: Session, user: User, ip_address: str) -> bool:
    """Registra una alerta WARNING si el usuario inicia sesion desde una IP distinta a la anterior."""
    norm_ip = (ip_address or "").strip()[:64]
    previous_ip = (user.last_login_ip or "").strip()
    changed = bool(previous_ip and norm_ip and previous_ip != norm_ip)

    if norm_ip:
        user.last_login_ip = norm_ip

    if changed:
        notif = UserNotification(
            user_id=user.id,
            event_type="NEW_IP_LOGIN",
            severity="WARNING",
            message=(
                f"Inicio de sesion detectado desde una nueva direccion IP: {norm_ip} "
                f"(direccion anterior: {previous_ip})."
            ),
            is_read=False,
            created_at=auth_clock.now(),
        )
        db.add(notif)

    db.commit()
    return changed
