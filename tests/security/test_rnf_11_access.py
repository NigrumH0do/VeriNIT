"""Pruebas de seguridad RNF-11: Anti-IDOR, RBAC admin y escaner automatico del Authentication Enforcer."""

from __future__ import annotations

from typing import Any

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import (
    AUTH_ENFORCER_DEPS,
    PUBLIC_ROUTES,
    require_admin,
    require_admin_html,
)
from app.core.models import Report, User
from app.main import app
from tests.conftest import (
    DEMO_USERS_BY_EMAIL,
    create_temp_user_in_db,
    login_with_totp,
    make_fresh_client,
)


def _collect_all_dependency_callables(dependant: Dependant) -> set[Any]:
    found: set[Any] = set()
    if dependant.call is not None:
        found.add(dependant.call)
    for sub in dependant.dependencies:
        found.update(_collect_all_dependency_callables(sub))
    return found


@pytest.mark.rnf("RNF-11")
@pytest.mark.asyncio
async def test_rnf11_idor_prevents_analista1_accessing_analista2_report_json_download_and_pdf(
    db_session: Session,
) -> None:
    """analista1 pidiendo informe, descarga JSON o PDF de analista2 debe recibir 403 Forbidden."""
    analista2 = db_session.scalar(select(User).where(User.email == "analista2@verinit.local"))
    assert analista2 is not None
    analista2_report = db_session.scalar(
        select(Report).where(Report.owner_id == analista2.id).limit(1)
    )
    assert analista2_report is not None, "Debe existir al menos un informe sembrado para analista2"

    a1 = DEMO_USERS_BY_EMAIL["analista1@verinit.local"]
    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, a1["email"], a1["password"], a1["totp_secret"])
        headers = {"Authorization": f"Bearer {auth_info['access_token']}"}
        rid = str(analista2_report.id)

        for path in (
            f"/api/reports/{rid}",
            f"/api/reports/{rid}/download",
            f"/api/reports/{rid}/pdf",
            f"/reports/{rid}",
            f"/reports/{rid}/download",
            f"/reports/{rid}/pdf",
        ):
            resp = await ac.get(path, headers=headers)
            assert resp.status_code == 403, (
                f"Control anti-IDOR fallo en {path}: esperado 403, recibido {resp.status_code}"
            )


@pytest.mark.rnf("RNF-11")
@pytest.mark.asyncio
async def test_rnf11_standard_user_blocked_from_admin_endpoints_with_403(
    db_session: Session,
) -> None:
    """Un usuario con rol `user` debe recibir 403 en todas las rutas /api/admin/* y /admin/*."""
    user, raw_pwd, totp_secret = create_temp_user_in_db(db_session, prefix="rnf11_rbac", role="user")
    async with await make_fresh_client() as ac:
        auth_info = await login_with_totp(ac, user.email, raw_pwd, totp_secret)
        headers = {"Authorization": f"Bearer {auth_info['access_token']}"}

        admin_checks = [
            ("GET", "/api/admin/audit"),
            ("POST", "/api/admin/audit/verify"),
            ("GET", "/api/admin/security-events"),
            ("POST", f"/api/admin/users/{user.id}/deactivate"),
            ("POST", "/api/admin/sources/sync"),
            ("GET", "/admin/audit"),
            ("GET", "/admin/security-events"),
        ]
        for method, path in admin_checks:
            resp = await ac.request(method, path, headers=headers)
            assert resp.status_code == 403, (
                f"RBAC fallo para rol user en {method} {path}: esperado 403, recibido {resp.status_code}"
            )


def _iter_api_routes(routes):
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router") and hasattr(route.original_router, "routes"):
            yield from _iter_api_routes(route.original_router.routes)
        elif hasattr(route, "routes"):
            yield from _iter_api_routes(route.routes)


@pytest.mark.rnf("RNF-11")
def test_rnf11_automatic_route_scanner_enforces_authentication_on_all_non_public_routes() -> None:
    """Escaner automatico de app.routes: toda ruta fuera de PUBLIC_ROUTES debe usar AUTH_ENFORCER_DEPS."""
    unprotected_routes: list[str] = []
    weak_admin_routes: list[str] = []
    scanned_protected = 0

    for route in _iter_api_routes(app.routes):
        deps = _collect_all_dependency_callables(route.dependant)
        methods = {m.upper() for m in (route.methods or set()) if m.upper() not in {"HEAD", "OPTIONS"}}

        for method in sorted(methods):
            if (method, route.path) in PUBLIC_ROUTES:
                continue
            scanned_protected += 1
            if not (deps & AUTH_ENFORCER_DEPS):
                unprotected_routes.append(f"{method} {route.path}")

            if route.path.startswith("/api/admin/") or route.path.startswith("/admin/"):
                if require_admin not in deps and require_admin_html not in deps:
                    weak_admin_routes.append(f"{method} {route.path}")

    assert scanned_protected > 0, "No se encontraron rutas protegidas registradas en app.routes"
    assert not unprotected_routes, (
        f"Rutas no publicas SIN Authentication Enforcer (AUTH_ENFORCER_DEPS): {unprotected_routes}"
    )
    assert not weak_admin_routes, (
        f"Rutas administrativas SIN dependencia require_admin/require_admin_html: {weak_admin_routes}"
    )
