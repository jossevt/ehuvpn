"""
Autodiagnóstico con la VPN levantada (--selftest).

Se ejecuta en un hilo mientras el bucle principal sigue reenviando paquetes,
y distingue dónde falla la conectividad:

  DNS interno   consulta UDP propia a los DNS del XML por www.ehu.eus
  DNS externo   ídem por un nombre de Internet (¿resuelven fuera de la UPV?)
  ping          red interna (DNS) e Internet por IP (1.1.1.1)
  TCP           conexión a 1.1.1.1:443 (Internet sin DNS)
  HTTPS         GET https://ifconfig.me/ip (DNS del sistema + TCP + TLS:
                si TCP va y esto no, sospechar de MTU: el certificado viaja
                en paquetes grandes)
"""

from __future__ import annotations

import os
import socket
import struct
import subprocess
import time
import urllib.request
from typing import Callable

# --------------------------------------------------------------------------
# DNS mínimo (RFC 1035) sobre UDP, para no depender del resolutor del sistema
# --------------------------------------------------------------------------


def build_query(name: str, ident: int) -> bytes:
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)   # RD=1, 1 pregunta
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\0"
    return header + qname + struct.pack("!HH", 1, 1)               # tipo A, clase IN


def _skip_name(msg: bytes, i: int) -> int:
    while True:
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:                 # puntero de compresión: 2 bytes
            return i + 2
        i += 1 + n


def parse_response(msg: bytes, ident: int) -> tuple[int, list[str]]:
    """-> (rcode, [IPv4...]). rcode 0 = NOERROR, 3 = NXDOMAIN, 5 = REFUSED."""
    rid, flags, qd, an, _, _ = struct.unpack_from("!HHHHHH", msg)
    if rid != ident:
        raise ValueError("id de respuesta DNS distinto")
    i = 12
    for _ in range(qd):
        i = _skip_name(msg, i) + 4
    ips = []
    for _ in range(an):
        i = _skip_name(msg, i)
        rtype, _, _, rdlen = struct.unpack_from("!HHIH", msg, i)
        i += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(msg[i:i + 4]))
        i += rdlen
    return flags & 0x0F, ips


def dns_query(server: str, name: str, timeout: float = 3) -> str:
    ident = int.from_bytes(os.urandom(2), "big")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(build_query(name, ident), (server, 53))
        rcode, ips = parse_response(s.recv(1500), ident)
    names = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
    if rcode != 0:
        raise RuntimeError(names.get(rcode, f"rcode {rcode}"))
    return ", ".join(ips) or "sin registros A"


# --------------------------------------------------------------------------
# Batería de pruebas
# --------------------------------------------------------------------------

def _ping(host: str) -> str:
    r = subprocess.run(["ping", "-c", "2", "-t", "4", host], capture_output=True, text=True)
    line = next((l for l in r.stdout.splitlines() if "packet loss" in l), r.stdout.strip())
    if r.returncode != 0:
        raise RuntimeError(line or "sin respuesta")
    return line


def _tcp(host: str, port: int) -> str:
    t = time.monotonic()
    with socket.create_connection((host, port), timeout=5) as s:
        return f"conectado en {1000 * (time.monotonic() - t):.0f} ms desde {s.getsockname()[0]}"


def _https(url: str) -> str:
    with urllib.request.urlopen(url, timeout=10) as r:
        body = " ".join(r.read(2000).decode(errors="replace").split())   # sin saltos de línea
        return f"HTTP {r.status}: {body[:60]}"


def run_all(dns_servers: list[str], out: Callable[[str], None]) -> int:
    dns = dns_servers[0] if dns_servers else "10.10.13.107"
    tests = [
        (f"DNS interno  @{dns} www.ehu.eus", lambda: dns_query(dns, "www.ehu.eus")),
        (f"DNS externo  @{dns} ifconfig.me", lambda: dns_query(dns, "ifconfig.me")),
        (f"DNS externo  @{dns} www.google.com", lambda: dns_query(dns, "www.google.com")),
        (f"ping interno {dns}", lambda: _ping(dns)),
        ("ping Internet 1.1.1.1", lambda: _ping("1.1.1.1")),
        ("TCP Internet 1.1.1.1:443", lambda: _tcp("1.1.1.1", 443)),
        ("TCP UPV/EHU www.ehu.eus:443", lambda: _tcp("www.ehu.eus", 443)),
        ("HTTPS https://ifconfig.me/ip", lambda: _https("https://ifconfig.me/ip")),
        ("HTTPS https://www.ehu.eus/", lambda: _https("https://www.ehu.eus/")),
    ]
    fails = 0
    out("  --- autodiagnóstico ---")
    for name, fn in tests:
        try:
            res = f"OK    {fn()}"
        except Exception as e:                 # noqa: BLE001 - informar de todo
            fails += 1
            res = f"FALLO {type(e).__name__}: {e}"
        out(f"  {name:<36} {res}")
    out(f"  --- {len(tests) - fails}/{len(tests)} correctas ---")
    return fails
