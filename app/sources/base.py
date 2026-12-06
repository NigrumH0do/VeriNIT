"""Contrato comun para adaptadores de fuentes OSINT (PLAN.md Secciones 3 y 3b)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

EstadoFuente = Literal["ok", "sin_hallazgos", "no_disponible", "desactualizado"]
SeveridadAlerta = Literal["LOW", "MEDIUM", "HIGH"]


@dataclass
class AlertaFuente:
    """Hallazgo normalizado con trazabilidad completa (fuente, fecha, enlace y regla)."""

    fuente: str
    titulo: str
    detalle: str
    severidad: SeveridadAlerta
    puntaje: int
    regla_id: str
    fecha_evento: str | None
    consultado_en: str
    url_fuente: str
    coincidencia_tipo: Literal["exacta_nit", "homonimo_nombre", "representante_legal"] = "exacta_nit"
    referencia: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResultadoFuente:
    """Contrato obligatorio: fetch(nit) -> ResultadoFuente."""

    fuente: str
    codigo: str
    estado: EstadoFuente
    alertas: list[AlertaFuente] = field(default_factory=list)
    consultado_en: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    url_fuente: str = ""
    ttl_segundos: int = 3600
    max_stale_segundos: int = 86400
    desde_cache: bool = False
    entidad: dict[str, Any] | None = None
    detalle_estado: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["alertas"] = [a.to_dict() for a in self.alertas]
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ResultadoFuente":
        alertas = [AlertaFuente(**a) for a in data.get("alertas", [])]
        return cls(
            fuente=data["fuente"],
            codigo=data["codigo"],
            estado=data["estado"],
            alertas=alertas,
            consultado_en=data["consultado_en"],
            url_fuente=data.get("url_fuente", ""),
            ttl_segundos=int(data.get("ttl_segundos", 3600)),
            max_stale_segundos=int(data.get("max_stale_segundos", 86400)),
            desde_cache=bool(data.get("desde_cache", False)),
            entidad=data.get("entidad"),
            detalle_estado=data.get("detalle_estado", ""),
        )


class FuenteAdapter(ABC):
    """Interfaz base que implementa cada fuente OSINT (Patron Adapter)."""

    codigo: str = ""
    nombre: str = ""
    nivel: int = 1
    ttl_segundos: int = 3600
    max_stale_segundos: int = 86400
    url_base: str = ""
    accepts_entity_context: bool = False

    @abstractmethod
    async def fetch(
        self,
        nit: str,
        *,
        company_name: str | None = None,
    ) -> ResultadoFuente:
        """Consulta la fuente para un NIT validado y retorna ResultadoFuente normalizado."""
