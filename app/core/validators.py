"""Validadores estrictos de entrada (RNF-01, RNF-02): NIT modulo 11, correo, contrasena >=12 chars."""

import re
from app.core.config import get_settings

NIT_REGEX = re.compile(r"^\d{6,10}-\d$", re.ASCII)
DIAN_WEIGHTS: tuple[int, ...] = (3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71)

STRICT_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$",
    re.ASCII,
)
SAFE_NAME_RE = re.compile(r"^[A-Za-zÁÉÍÓÚáéíóúÑñÜü0-9 .,'-]{2,120}$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def reject_control_and_nulls(value: str, field_name: str = "campo") -> str:
    if "\x00" in value or CONTROL_CHARS_RE.search(value):
        raise ValueError(f"El {field_name} contiene caracteres de control o bytes nulos no permitidos.")
    return value


def calculate_check_digit(base_digits: str) -> int:
    """Calcula el digito de verificacion oficial DIAN (modulo 11) para un NIT colombiano."""
    if not base_digits.isascii() or not base_digits.isdigit() or not (6 <= len(base_digits) <= 10):
        raise ValueError("La base del NIT debe tener entre 6 y 10 digitos ASCII.")
    total = sum(int(d) * DIAN_WEIGHTS[i] for i, d in enumerate(reversed(base_digits)))
    rem = total % 11
    return 11 - rem if rem > 1 else rem


def validate_nit(raw_nit: str) -> str:
    """Valida estrictamente formato NNNNNNNNN-D (ASCII) y digito de verificacion modulo 11."""
    if not isinstance(raw_nit, str):
        raise ValueError("El NIT debe ser una cadena de texto.")
    reject_control_and_nulls(raw_nit, "NIT")
    if len(raw_nit) > 20:
        raise ValueError("El NIT excede la longitud maxima permitida.")
    cleaned = raw_nit.strip()
    if not NIT_REGEX.match(cleaned):
        raise ValueError("Formato de NIT invalido. Use entre 6 y 10 digitos seguidos de guion y digito de verificacion (ej. 900100201-8).")
    base, dv_str = cleaned.split("-", 1)
    expected = calculate_check_digit(base)
    if int(dv_str) != expected:
        raise ValueError(f"Digito de verificacion invalido para el NIT {base}.")
    return f"{base}-{dv_str}"


def is_valid_nit(raw_nit: str) -> bool:
    try:
        validate_nit(raw_nit)
        return True
    except ValueError:
        return False


def validate_strict_email(value: str) -> str:
    reject_control_and_nulls(value, "correo")
    if len(value) > 254:
        raise ValueError("El correo electronico excede la longitud maxima permitida.")
    cleaned = value.strip().lower()
    if not STRICT_EMAIL_RE.match(cleaned):
        raise ValueError("Correo electronico invalido.")
    return cleaned


def validate_password_strength(value: str) -> str:
    reject_control_and_nulls(value, "contrasena")
    min_len = get_settings().password_min_length
    if len(value) < min_len or len(value) > 128:
        raise ValueError(f"La contrasena debe tener entre {min_len} y 128 caracteres.")
    if not any(c.islower() for c in value):
        raise ValueError("La contrasena debe incluir al menos una letra minuscula.")
    if not any(c.isupper() for c in value):
        raise ValueError("La contrasena debe incluir al menos una letra mayuscula.")
    if not any(c.isdigit() for c in value):
        raise ValueError("La contrasena debe incluir al menos un digito.")
    if not any(not c.isalnum() for c in value):
        raise ValueError("La contrasena debe incluir al menos un simbolo.")
    return value


def validate_safe_name(value: str) -> str:
    reject_control_and_nulls(value, "nombre")
    if len(value) > 120:
        raise ValueError("El nombre excede la longitud maxima de 120 caracteres.")
    cleaned = value.strip()
    if not SAFE_NAME_RE.match(cleaned):
        raise ValueError("El nombre contiene caracteres no permitidos.")
    return cleaned
