"""
Fase 2: apertura del túnel y entramado (framing) de PPP sobre TLS.

Capas:
    TCP (443) -> TLS (socket propio, NO http.client) -> petición HTTP única
              -> a partir de ahí, flujo binario de tramas PPP encapsuladas

Petición (una sola, nunca hay respuesta HTTP si la cookie es válida):
    GET /remote/sslvpn-tunnel HTTP/1.1
    Host: vpn2.ehu.eus
    Cookie: SVPNCOOKIE=...

Cada trama en el flujo TLS (enteros big-endian, "orden de red"):

    0      2      4      6      8
    +------+------+------+------+---------------------+
    | total| 5050 | plen | proto|  payload PPP ...    |
    +------+------+------+------+---------------------+
    total = 6 + plen      plen = 2 (proto) + len(payload)

TLS es un flujo de bytes como TCP: un recv() puede traer media trama o
varias. Por eso el decodificador acumula en un búfer y solo entrega tramas
completas.
"""

from __future__ import annotations

import select
import socket
import ssl
import struct

from .auth import USER_AGENT, tls_context

HEADER = struct.Struct("!HHH")   # total, magic, ppp_len
MAGIC = 0x5050


class TunnelError(Exception):
    pass


class TunnelClosed(TunnelError):
    pass


class FramingError(TunnelError):
    pass


class CookieRejected(TunnelError):
    """El servidor contestó HTTP en vez de PPP: la cookie ya no vale (no reintentar)."""


# --------------------------------------------------------------------------
# Entramado
# --------------------------------------------------------------------------

def encode_frame(proto: int, payload: bytes) -> bytes:
    ppp = proto.to_bytes(2, "big") + payload
    return HEADER.pack(HEADER.size + len(ppp), MAGIC, len(ppp)) + ppp


class FrameDecoder:
    """Convierte el flujo de bytes en tramas (proto, payload)."""

    def __init__(self) -> None:
        self.buf = bytearray()

    def feed(self, data: bytes) -> list[tuple[int, bytes]]:
        self.buf += data
        out: list[tuple[int, bytes]] = []
        while len(self.buf) >= HEADER.size:
            total, magic, ppp_len = HEADER.unpack_from(self.buf)
            head = bytes(self.buf[:HEADER.size]).hex(" ")
            if magic != MAGIC:
                raise FramingError(f"magic {magic:#06x} != 0x5050 (cabecera {head})")
            if total != HEADER.size + ppp_len or ppp_len < 2:
                raise FramingError(f"longitudes incoherentes (cabecera {head})")
            if len(self.buf) < total:
                break                       # trama incompleta: esperar más bytes
            ppp = bytes(self.buf[HEADER.size:total])
            del self.buf[:total]
            if ppp[:2] == b"\xff\x03":      # Address/Control HDLC (no suele venir)
                ppp = ppp[2:]
            out.append((int.from_bytes(ppp[:2], "big"), ppp[2:]))
        return out


# --------------------------------------------------------------------------
# Socket TLS del túnel
# --------------------------------------------------------------------------

def build_tunnel_request(host: str, cookie: str) -> bytes:
    return (f"GET /remote/sslvpn-tunnel HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            f"Cookie: SVPNCOOKIE={cookie}\r\n"
            f"\r\n").encode("ascii")


def open_tunnel(host: str, port: int, cookie: str, timeout: float = 15,
                connect_ip: str | None = None) -> ssl.SSLSocket:
    """TCP connect + handshake TLS + envío de la petición del túnel.

    connect_ip: conectar a esa IP sin resolver `host` (al reconectar, el DNS
    apunta a la VPN caída). El certificado se sigue verificando contra `host`.
    """
    raw = socket.create_connection((connect_ip or host, port), timeout=timeout)
    try:
        tls = tls_context().wrap_socket(raw, server_hostname=host)
    except BaseException:
        raw.close()
        raise
    tls.sendall(build_tunnel_request(host, cookie))
    return tls


_WOULD_BLOCK_R = (ssl.SSLWantReadError, BlockingIOError)
_WOULD_BLOCK_W = (ssl.SSLWantWriteError, BlockingIOError)


class Tunnel:
    """Socket TLS del túnel (no bloqueante) + decodificador de tramas.

    Ojo con TLS y select(): OpenSSL descifra registros enteros y puede
    guardar datos ya descifrados en su búfer interno. select() solo mira el
    socket del kernel, así que hay que leer hasta SSLWantReadError y
    consultar pending() antes de volver a dormir en select().
    """

    def __init__(self, sock, send_timeout: float = 15) -> None:
        self.sock = sock
        self.sock.setblocking(False)
        self.dec = FrameDecoder()
        self.send_timeout = send_timeout
        self._first = True
        self._eof = False

    def fileno(self) -> int:
        return self.sock.fileno()

    def pending(self) -> bool:
        return self.sock.pending() > 0 or self._eof

    def send(self, proto: int, payload: bytes) -> None:
        view = memoryview(encode_frame(proto, payload))
        while view:
            try:
                view = view[self.sock.send(view):]
            except _WOULD_BLOCK_W:
                self._wait(write=True)
            except ssl.SSLWantReadError:      # renegociación/KeyUpdate de TLS
                self._wait(write=False)

    def _wait(self, write: bool) -> None:
        r, w = ([], [self.sock]) if write else ([self.sock], [])
        if not any(select.select(r, w, [], self.send_timeout)):
            raise TunnelError("timeout enviando por el túnel")

    def read_available(self) -> list[tuple[int, bytes]]:
        """Lee todo lo disponible sin bloquear y devuelve las tramas completas.

        Lanza TunnelError si el servidor contesta HTTP (cookie rechazada) y
        TunnelClosed si cierra la conexión.
        """
        frames: list[tuple[int, bytes]] = []
        while True:
            if self._eof:
                if frames:
                    return frames            # entregar lo leído; cerrar en la próxima
                raise TunnelClosed("el servidor cerró la conexión TLS")
            try:
                data = self.sock.recv(65536)
            except _WOULD_BLOCK_R:
                return frames
            if not data:
                self._eof = True
                continue
            if self._first and data.startswith(b"HTTP/"):
                line = data.split(b"\r\n", 1)[0].decode("latin-1")
                raise CookieRejected(f"el servidor respondió HTTP en vez de PPP: {line!r} "
                                     "(¿cookie caducada o sesión cerrada?)")
            self._first = False
            frames += self.dec.feed(data)

    def recv_frames(self, timeout: float) -> list[tuple[int, bytes]]:
        """Espera hasta `timeout` s a que haya datos y devuelve las tramas."""
        if not self.pending():
            select.select([self.sock], [], [], timeout)
        return self.read_available()

    def close(self) -> None:
        self.sock.close()
