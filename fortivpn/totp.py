"""TOTP (RFC 6238 sobre HOTP, RFC 4226) con la biblioteca estándar.

código = truncar(HMAC-SHA1(semilla, contador)) mod 10^dígitos,
contador = (hora Unix // periodo) en 8 bytes big-endian.
Es lo mismo que calcula la app Contraseñas a partir del QR (otpauth://).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlparse


@dataclass
class TOTP:
    secret: bytes
    digits: int = 6
    period: int = 30
    algorithm: str = "sha1"

    def at(self, t: float) -> str:
        counter = struct.pack(">Q", int(t) // self.period)
        mac = hmac.new(self.secret, counter, getattr(hashlib, self.algorithm)).digest()
        off = mac[-1] & 0x0F                                 # truncado dinámico
        n = struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF
        return str(n % 10 ** self.digits).zfill(self.digits)

    def remaining(self, t: float) -> float:
        return self.period - t % self.period

    def now(self, min_left: float = 3.0, sleep=time.sleep, clock=time.time) -> str:
        """Código actual; si le quedan menos de min_left s, espera al siguiente
        (que no caduque entre que lo calculamos y el servidor lo comprueba)."""
        t = clock()
        if self.remaining(t) < min_left:
            sleep(self.remaining(t) + 0.2)
            t = clock()
        return self.at(t)


def b32decode(secret: str) -> bytes:
    s = secret.replace(" ", "").replace("-", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def parse(text: str) -> TOTP:
    """Acepta un URI otpauth://totp/...?secret=... o la semilla base32 a secas."""
    text = text.strip()
    if not text.lower().startswith("otpauth://"):
        return TOTP(b32decode(text))
    u = urlparse(text)
    if u.netloc.lower() != "totp":
        raise ValueError(f"solo se admite TOTP, no {u.netloc!r}")
    q = {k.lower(): v[0] for k, v in parse_qs(u.query).items()}
    if "secret" not in q:
        raise ValueError("el URI otpauth no trae secret=")
    algo = q.get("algorithm", "SHA1").lower()
    if algo not in ("sha1", "sha256", "sha512"):
        raise ValueError(f"algoritmo no soportado: {algo}")
    return TOTP(b32decode(unquote(q["secret"])), int(q.get("digits", 6)),
                int(q.get("period", 30)), algo)
