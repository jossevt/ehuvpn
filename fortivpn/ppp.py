"""
PPP (RFC 1661 LCP, RFC 1332 IPCP): decodificación y negociación mínima.

Paquete de control (LCP, IPCP...):
    code(1) | id(1) | length(2, incluye estas 4 cabeceras) | datos
Datos de Conf-Req/Ack/Nak/Rej = lista de opciones TLV:
    type(1) | len(1, incluye type y len) | valor

Negociación: cada extremo manda su Conf-Req y contesta al del otro. Un
protocolo de control está OPENED cuando hemos ENVIADO un Conf-Ack (aceptamos
lo del otro) y hemos RECIBIDO un Conf-Ack (el otro acepta lo nuestro).
LCP primero; IPCP solo cuando LCP está OPENED.

Diseño "sans-IO": estas clases no tocan sockets. Reciben (proto, payload) y
devuelven la lista de (proto, payload) que hay que enviar. Así se prueban sin
red y el bucle de E/S (fase 4) queda aparte.

Observado en vpn2.ehu.eus: el servidor NO habla primero y NO retransmite su
Conf-Req, así que el cliente debe llevar la iniciativa.
"""

from __future__ import annotations

import ipaddress
import os
import struct
from dataclasses import dataclass

CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ = 1, 2, 3, 4
TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ = 5, 6, 7, 8
ECHO_REQ, ECHO_REP, DISCARD_REQ = 9, 10, 11

PROTO_LCP, PROTO_IPCP, PROTO_IPV6CP = 0xC021, 0x8021, 0x8057
PROTO_IPV4, PROTO_IPV6 = 0x0021, 0x0057

PROTOCOLS = {PROTO_LCP: "LCP", PROTO_IPCP: "IPCP", PROTO_IPV6CP: "IPV6CP",
             PROTO_IPV4: "IPv4", PROTO_IPV6: "IPv6", 0x80FD: "CCP", 0xC023: "PAP"}

CODES = {1: "Conf-Req", 2: "Conf-Ack", 3: "Conf-Nak", 4: "Conf-Rej",
         5: "Term-Req", 6: "Term-Ack", 7: "Code-Rej", 8: "Proto-Rej",
         9: "Echo-Req", 10: "Echo-Rep", 11: "Discard-Req"}

LCP_OPTS = {1: "MRU", 2: "ACCM", 3: "Auth", 5: "Magic", 7: "PFC", 8: "ACFC"}
IPCP_OPTS = {3: "IP", 129: "DNS1", 130: "NBNS1", 131: "DNS2", 132: "NBNS2"}


class PPPError(Exception):
    pass


@dataclass
class CPPacket:
    code: int
    ident: int
    data: bytes


def parse_cp(payload: bytes) -> CPPacket:
    if len(payload) < 4:
        raise PPPError("paquete de control demasiado corto")
    code, ident, length = struct.unpack_from("!BBH", payload)
    if not 4 <= length <= len(payload):
        raise PPPError(f"length={length} incoherente (hay {len(payload)} bytes)")
    return CPPacket(code, ident, payload[4:length])   # lo que sobra es relleno


def parse_options(data: bytes) -> list[tuple[int, bytes]]:
    opts, i = [], 0
    while i < len(data):
        if i + 2 > len(data):
            raise PPPError("opción truncada")
        t, ln = data[i], data[i + 1]
        if ln < 2 or i + ln > len(data):
            raise PPPError(f"opción {t} con len={ln} inválida")
        opts.append((t, data[i + 2:i + ln]))
        i += ln
    return opts


def build_options(opts: list[tuple[int, bytes]]) -> bytes:
    return b"".join(bytes([t, 2 + len(v)]) + v for t, v in opts)


def build_cp(code: int, ident: int, data: bytes = b"") -> bytes:
    return struct.pack("!BBH", code, ident, 4 + len(data)) + data


def lcp_conf_req(ident: int, magic: bytes, mru: int = 1354) -> bytes:
    """Conf-Req mínimo: MRU + Magic-Number (detección de bucles, RFC 1661 §6.4)."""
    return build_cp(1, ident, build_options([(1, mru.to_bytes(2, "big")), (5, magic)]))


def _fmt_opt(proto: int, t: int, v: bytes) -> str:
    names = LCP_OPTS if proto == PROTO_LCP else IPCP_OPTS
    name = names.get(t, f"opt{t}")
    if proto == PROTO_LCP and t == 1 and len(v) == 2:
        val = str(int.from_bytes(v, "big"))
    elif proto == PROTO_IPCP and len(v) == 4:
        val = str(ipaddress.IPv4Address(v))
    elif v:
        val = "0x" + v.hex()
    else:
        return name
    return f"{name}={val}"


def describe(proto: int, payload: bytes) -> str:
    """Una línea legible por trama, para el sniffer."""
    pname = PROTOCOLS.get(proto, f"proto {proto:#06x}")
    if proto not in (PROTO_LCP, PROTO_IPCP, PROTO_IPV6CP):
        return f"{pname} ({len(payload)} bytes)"
    try:
        p = parse_cp(payload)
        s = f"{pname} {CODES.get(p.code, f'code{p.code}')} id={p.ident}"
        if 1 <= p.code <= 4:
            s += " " + " ".join(_fmt_opt(proto, t, v) for t, v in parse_options(p.data))
        elif p.code in (9, 10, 11) and len(p.data) >= 4:
            s += f" Magic=0x{p.data[:4].hex()}"
        return s.rstrip()
    except PPPError as e:
        return f"{pname} malformado: {e}"


# --------------------------------------------------------------------------
# Negociación (máquina de estados simplificada de RFC 1661 §4)
# --------------------------------------------------------------------------

def _new_magic() -> bytes:
    while True:
        m = os.urandom(4)
        if m != b"\0\0\0\0":       # 0 está prohibido como Magic-Number
            return m


Options = list[tuple[int, bytes]]


class ControlProtocol:
    """Lo común a LCP e IPCP: Conf-Req/Ack/Nak/Rej, Term y retransmisión."""

    proto = 0
    name = "?"
    restart = 3.0          # Restart timer (s) de RFC 1661
    max_configure = 10     # Max-Configure

    def __init__(self) -> None:
        self.ident = 0
        self.req_ident: int | None = None
        self.started = False
        self.ack_sent = False      # aceptamos las opciones del otro
        self.ack_rcvd = False      # el otro aceptó las nuestras
        self.closed = False
        self.last_sent = 0.0
        self.tries = 0

    @property
    def opened(self) -> bool:
        return self.ack_sent and self.ack_rcvd and not self.closed

    # -- a especializar -----------------------------------------------------
    def my_options(self) -> Options:
        return []

    def check_options(self, opts: Options) -> tuple[Options, Options]:
        """Devuelve (nak, rej). Si ambas vacías, se acepta todo."""
        return [], list(opts)

    def apply_nak(self, opts: Options) -> None: ...
    def apply_rej(self, opts: Options) -> None: ...
    def on_acked_peer(self, opts: Options) -> None: ...

    def other(self, p: CPPacket, payload: bytes, now: float) -> list[bytes]:
        return [build_cp(CODE_REJ, self.next_ident(), payload)]

    # -- mecánica común -----------------------------------------------------
    def next_ident(self) -> int:
        self.ident = (self.ident + 1) & 0xFF
        return self.ident

    def _conf_req(self, now: float, retransmit: bool = False) -> bytes:
        if not retransmit or self.req_ident is None:
            self.req_ident = self.next_ident()   # opciones nuevas -> id nuevo
        self.last_sent = now
        self.tries += 1
        return build_cp(CONF_REQ, self.req_ident, build_options(self.my_options()))

    def open(self, now: float) -> list[bytes]:
        self.started, self.tries = True, 0
        return [self._conf_req(now)]

    def reset(self) -> None:
        self.started = self.ack_sent = self.ack_rcvd = False
        self.tries = 0

    def tick(self, now: float) -> list[bytes]:
        """Retransmite nuestro Conf-Req si no llega el Ack."""
        if (self.started and not self.ack_rcvd and not self.closed
                and now - self.last_sent >= self.restart):
            if self.tries >= self.max_configure:
                raise PPPError(f"{self.name}: sin Conf-Ack tras {self.tries} Conf-Req")
            return [self._conf_req(now, retransmit=True)]
        return []

    def receive(self, payload: bytes, now: float) -> list[bytes]:
        p = parse_cp(payload)
        if p.code == CONF_REQ:
            out = []
            if self.opened:                    # el otro renegocia
                self.ack_rcvd = False
                out.append(self._conf_req(now))
            opts = parse_options(p.data)
            nak, rej = self.check_options(opts)
            if rej:                            # Rej tiene prioridad sobre Nak
                out.append(build_cp(CONF_REJ, p.ident, build_options(rej)))
                self.ack_sent = False
            elif nak:
                out.append(build_cp(CONF_NAK, p.ident, build_options(nak)))
                self.ack_sent = False
            else:
                out.append(build_cp(CONF_ACK, p.ident, p.data))
                self.ack_sent = True
                self.on_acked_peer(opts)
            return out
        if p.code in (CONF_ACK, CONF_NAK, CONF_REJ):
            if p.ident != self.req_ident:
                return []                      # respuesta a un Conf-Req viejo
            if p.code == CONF_ACK:
                self.ack_rcvd = True
                return []
            opts = parse_options(p.data)
            (self.apply_nak if p.code == CONF_NAK else self.apply_rej)(opts)
            return [self._conf_req(now)]
        if p.code == TERM_REQ:
            self.closed = True
            return [build_cp(TERM_ACK, p.ident)]
        if p.code == TERM_ACK:
            self.closed = True
            return []
        if p.code == CODE_REJ:
            return []
        return self.other(p, payload, now)


class LCP(ControlProtocol):
    proto, name = PROTO_LCP, "LCP"

    def __init__(self, mru: int | None = 1354) -> None:
        super().__init__()
        self.mru = mru                     # lo que pedimos recibir
        self.magic: bytes | None = _new_magic()
        self.peer_mru = 1500               # por defecto si el otro no dice nada
        self.peer_magic: bytes | None = None
        self.rejected_protocols: set[int] = set()
        self.last_echo_reply: float | None = None

    def my_options(self) -> Options:
        opts = []
        if self.mru:
            opts.append((1, self.mru.to_bytes(2, "big")))
        if self.magic:
            opts.append((5, self.magic))
        return opts

    def check_options(self, opts):
        nak, rej = [], []
        for t, v in opts:
            if t == 1 and len(v) == 2:               # MRU
                continue
            if t == 2 and len(v) == 4:               # ACCM: irrelevante sobre TLS
                continue
            if t == 5 and len(v) == 4:               # Magic
                if v == self.magic:                  # ¿bucle? (RFC 1661 §6.4)
                    nak.append((5, _new_magic()))
                continue
            rej.append((t, v))   # Auth, PFC, ACFC...: cambiarían el formato
        return nak, rej

    def on_acked_peer(self, opts):
        for t, v in opts:
            if t == 1:
                self.peer_mru = int.from_bytes(v, "big")
            elif t == 5:
                self.peer_magic = v

    def apply_nak(self, opts):
        for t, v in opts:
            if t == 1 and len(v) == 2:
                self.mru = int.from_bytes(v, "big")
            elif t == 5:
                self.magic = _new_magic()

    def apply_rej(self, opts):
        for t, _ in opts:
            if t == 1:
                self.mru = None
            elif t == 5:
                self.magic = None

    def other(self, p, payload, now):
        if p.code == ECHO_REQ:                       # DPD del servidor
            if not self.opened:
                return []
            return [build_cp(ECHO_REP, p.ident, (self.magic or bytes(4)) + p.data[4:])]
        if p.code == ECHO_REP:
            self.last_echo_reply = now
            return []
        if p.code == PROTO_REJ:
            if len(p.data) >= 2:
                self.rejected_protocols.add(int.from_bytes(p.data[:2], "big"))
            return []
        if p.code == DISCARD_REQ:
            return []
        return super().other(p, payload, now)

    def echo_request(self) -> bytes:
        return build_cp(ECHO_REQ, self.next_ident(), self.magic or bytes(4))

    def terminate(self) -> bytes:
        return build_cp(TERM_REQ, self.next_ident())

    def protocol_reject(self, proto: int, payload: bytes) -> bytes:
        data = proto.to_bytes(2, "big") + payload
        return build_cp(PROTO_REJ, self.next_ident(), data[:self.peer_mru - 4])


class IPCP(ControlProtocol):
    proto, name = PROTO_IPCP, "IPCP"

    def __init__(self, requested_ip: str | None = None) -> None:
        super().__init__()
        self.local_ip = requested_ip or "0.0.0.0"
        self.send_ip = True
        self.peer_ip: str | None = None

    def my_options(self):
        if not self.send_ip:
            return []
        return [(3, ipaddress.IPv4Address(self.local_ip).packed)]

    def check_options(self, opts):
        rej = []
        for t, v in opts:
            if t == 3 and len(v) == 4 and v != bytes(4):
                continue
            rej.append((t, v))     # compresión VJ, IP 0.0.0.0 (no asignamos), ...
        return [], rej

    def on_acked_peer(self, opts):
        for t, v in opts:
            if t == 3:
                self.peer_ip = str(ipaddress.IPv4Address(v))

    def apply_nak(self, opts):
        for t, v in opts:
            if t == 3 and len(v) == 4:
                self.local_ip = str(ipaddress.IPv4Address(v))   # el servidor manda

    def apply_rej(self, opts):
        if any(t == 3 for t, _ in opts):
            self.send_ip = False


Frame = tuple[int, bytes]


class PPPSession:
    """LCP + IPCP. handle()/tick() devuelven las tramas a enviar.

    Los paquetes IPv4 (proto 0x0021) no pasan por aquí: el bucle de E/S los
    lleva directamente a la interfaz utun.
    """

    def __init__(self, requested_ip: str | None = None, mru: int | None = 1354):
        self.lcp = LCP(mru)
        self.ipcp = IPCP(requested_ip)
        self._early: list[bytes] = []      # IPCP llegado antes de LCP OPENED

    @property
    def established(self) -> bool:
        return self.lcp.opened and self.ipcp.opened

    @property
    def terminated(self) -> bool:
        return self.lcp.closed

    def start(self, now: float) -> list[Frame]:
        return [(PROTO_LCP, p) for p in self.lcp.open(now)]

    def handle(self, proto: int, payload: bytes, now: float) -> list[Frame]:
        out: list[Frame] = []
        if proto == PROTO_LCP:
            was_open = self.lcp.opened
            out += [(PROTO_LCP, p) for p in self.lcp.receive(payload, now)]
            if was_open and not self.lcp.opened:
                self.ipcp.reset()                    # LCP renegocia: IPCP de cero
            if self.lcp.opened and not self.ipcp.started:
                out += [(PROTO_IPCP, p) for p in self.ipcp.open(now)]
                early, self._early = self._early, []
                for pkt in early:
                    out += [(PROTO_IPCP, p) for p in self.ipcp.receive(pkt, now)]
        elif proto == PROTO_IPCP:
            if self.lcp.opened:
                out += [(PROTO_IPCP, p) for p in self.ipcp.receive(payload, now)]
            else:
                self._early.append(payload)   # el servidor no retransmite: guardarlo
        elif proto == PROTO_IPV4:
            pass
        elif self.lcp.opened:                 # IPV6CP, CCP...: no soportados
            out.append((PROTO_LCP, self.lcp.protocol_reject(proto, payload)))
        return out

    def tick(self, now: float) -> list[Frame]:
        out = [(PROTO_LCP, p) for p in self.lcp.tick(now)]
        if self.lcp.opened:
            out += [(PROTO_IPCP, p) for p in self.ipcp.tick(now)]
        return out

    def terminate(self) -> list[Frame]:
        return [(PROTO_LCP, self.lcp.terminate())]
