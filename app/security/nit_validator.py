"""Validacion estricta de NIT colombiano segun algoritmo DIAN modulo 11 (RNF-01)."""

import re

NIT_REGEX = re.compile(r"^\d{6,10}-\d$", re.ASCII)
DIAN_WEIGHTS = (3, 7, 13, 17, 19, 23, 29, 37, 41, 43, 47, 53, 59, 67, 71)


def calculate_check_digit(base_digits: str) -> int:
    """Calcula el digito de verificacion DIAN (modulo 11) para la parte base del NIT."""
    if (
        not isinstance(base_digits, str)
        or not base_digits
        or not base_digits.isascii()
        or not base_digits.isdigit()
    ):
        raise ValueError("La base del NIT debe contener unicamente digitos numericos.")
    if len(base_digits) > len(DIAN_WEIGHTS):
        raise ValueError("La longitud de la base del NIT excede el maximo permitido por la DIAN.")

    total = sum(
        int(digit) * DIAN_WEIGHTS[idx]
        for idx, digit in enumerate(reversed(base_digits))
    )
    remainder = total % 11
    return remainder if remainder in (0, 1) else 11 - remainder


def validate_nit(raw_nit: str) -> str:
    """Valida formato y digito de verificacion DIAN del NIT y retorna la forma normalizada."""
    if not isinstance(raw_nit, str):
        raise ValueError("El NIT debe ser una cadena de texto valida.")

    cleaned = raw_nit.strip()
    if not NIT_REGEX.fullmatch(cleaned):
        raise ValueError(
            "Formato de NIT invalido. Debe tener entre 6 y 10 digitos, un guion y "
            "el digito de verificacion (ejemplo: 900100201-8)."
        )

    base, dv_str = cleaned.split("-", 1)
    expected_dv = calculate_check_digit(base)
    if int(dv_str) != expected_dv:
        raise ValueError(
            f"Digito de verificacion invalido para el NIT {base}. "
            f"Segun el algoritmo DIAN modulo 11 el digito esperado es {expected_dv}."
        )

    return f"{base}-{dv_str}"


def is_valid_nit(raw_nit: str) -> bool:
    """Indica si el NIT proporcionado cumple formato y digito de verificacion DIAN."""
    try:
        validate_nit(raw_nit)
        return True
    except ValueError:
        return False
