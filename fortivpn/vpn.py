"""
Fase 4: bucle de E/S que une el túnel TLS, la sesión PPP y la interfaz utun.

            select()
   utun  ──IPv4──►  Link  ──trama 0x0021──►  TLS (servidor)
   utun  ◄──IPv4──  Link  ◄──trama 0x0021──  TLS
                     │
                     └─ LCP/IPCP ─► PPPSession (negociación, Echo, Term)

Un único hilo: select() espera a que alguno de los dos descriptores tenga
datos (o a que venza el temporizador de retransmisión de PPP).
"""

from __future__ import annotations

import select
import socket
import time
from dataclasses import dataclass
from typing import Callable

from . import ppp
from .tunnel import CookieRejected, TunnelError


IP_PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP"}


def describe_ipv4(pkt: bytes) -> str:
    """'TCP 10.254.65.13:51000 -> 1.2.3.4:443 len=60' a partir de la cabecera IPv4."""
    if len(pkt) < 20 or pkt[0] >> 4 != 4:
        return f"no-IPv4 len={len(pkt)}"
    ihl = (pkt[0] & 0x0F) * 4
    proto = pkt[9]
    src, dst = socket.inet_ntoa(pkt[12:16]), socket.inet_ntoa(pkt[16:20])
    name = IP_PROTOS.get(proto, f"proto{proto}")
    if proto in (6, 17) and len(pkt) >= ihl + 4:
        sp, dp = int.from_bytes(pkt[ihl:ihl + 2], "big"), int.from_bytes(pkt[ihl + 2:ihl + 4], "big")
        src, dst = f"{src}:{sp}", f"{dst}:{dp}"
    extra = ""
    if proto == 6 and len(pkt) >= ihl + 14:
        flags = pkt[ihl + 13]
        extra = " [" + "".join(c for c, b in zip("FSRPAU", range(6)) if flags >> b & 1) + "]"
    return f"{name} {src} -> {dst} len={len(pkt)}{extra}"


@dataclass
class Stats:
    rx_pkts: int = 0     # servidor -> utun
    rx_bytes: int = 0
    tx_pkts: int = 0     # utun -> servidor
    tx_bytes: int = 0
    dropped: int = 0     # IPv6, antes de OPENED, cola del kernel llena...

    def __str__(self) -> str:
        return (f"recibidos {self.rx_pkts} paq / {self.rx_bytes} B, "
                f"enviados {self.tx_pkts} paq / {self.tx_bytes} B, "
                f"descartados {self.dropped}")


class LinkDown(TunnelError):
    """El enlace ha muerto (DPD, Term-Req del servidor, corte forzado...)."""


class Link:
    """Bucle de reenvío + detección de caídas (DPD) + reconexión.

    DPD: si no llega NADA del servidor en `dpd_interval` s, mandamos un LCP
    Echo-Req; con `dpd_max` seguidos sin respuesta, el enlace está muerto.
    (El FortiGate no manda Echo por su cuenta: lo observamos en la fase 3.)

    Reconexión: si hay `opener` (función que abre un Tunnel nuevo) y el enlace
    ya había llegado a OPENED, se reabre TLS + PPP con la misma cookie sin
    tocar utun/rutas/DNS, reintentando con espera creciente durante
    `reconnect_window` s (reloj de pared: cuenta también el tiempo dormido).
    """

    def __init__(self, tunnel, sess: ppp.PPPSession, utun=None,
                 log: Callable[[str, int, bytes], None] | None = None,
                 on_established: Callable[["Link"], None] | None = None,
                 trace_ip: Callable[[str], None] | None = None, *,
                 opener: Callable[[], object] | None = None,
                 on_reconnected: Callable[["Link", str], None] | None = None,
                 notify: Callable[[str], None] = print,
                 on_lost: Callable[["Link"], None] | None = None,
                 dpd_interval: float = 10.0, dpd_max: int = 3,
                 reconnect_window: float = 255.0,
                 backoff: tuple[float, ...] = (0, 1, 2, 4, 8, 15),
                 negotiate_timeout: float = 15.0) -> None:
        self.tunnel, self.sess, self.utun = tunnel, sess, utun
        self.log = log or (lambda *a: None)
        self.trace_ip = trace_ip
        self.on_established = on_established
        self.on_reconnected = on_reconnected
        self.opener = opener
        self.notify = notify
        self.on_lost = on_lost
        self.dpd_interval, self.dpd_max = dpd_interval, dpd_max
        self.reconnect_window, self.backoff = reconnect_window, backoff
        self.negotiate_timeout = negotiate_timeout
        self.stats = Stats()
        self.up = False              # PPP OPENED en el túnel actual
        self.connected_once = False  # alguna vez OPENED (solo entonces se reconecta)
        self.reconnects = 0
        self.stop = False            # otro hilo (p. ej. --selftest) puede pedir parar
        self.force_drop = False      # SIGUSR1: simular corte del TLS
        self.blackhole = False       # SIGUSR2: descartar todo lo recibido (probar DPD)
        self._select = select.select
        self._reset_dpd()

    def _reset_dpd(self) -> None:
        self.last_rx = time.monotonic()
        self.echo_sent_at = 0.0
        self.echo_unanswered = 0

    # -- envío de control -------------------------------------------------
    def send(self, frames) -> None:
        for proto, payload in frames:
            self.tunnel.send(proto, payload)
            self.log(">", proto, payload)

    def start(self) -> None:
        self.send(self.sess.start(time.monotonic()))

    # -- una vuelta del bucle ---------------------------------------------
    def from_tunnel(self) -> None:
        frames = self.tunnel.read_available()
        if self.blackhole:
            self.stats.dropped += len(frames)
            return
        if frames:
            self.last_rx = time.monotonic()      # cualquier trama demuestra que vive
            self.echo_unanswered = 0
        for proto, payload in frames:
            if proto == ppp.PROTO_IPV4:
                if self.trace_ip:
                    self.trace_ip(f"< {describe_ipv4(payload)}")
                if self.utun is not None and self.sess.established \
                        and self.utun.write(payload, socket.AF_INET):
                    self.stats.rx_pkts += 1
                    self.stats.rx_bytes += len(payload)
                else:
                    self.stats.dropped += 1
                continue
            self.log("<", proto, payload)
            self.send(self.sess.handle(proto, payload, time.monotonic()))

    def from_utun(self) -> None:
        for family, pkt in self.utun.read_packets():
            if self.trace_ip and family == socket.AF_INET:
                self.trace_ip(f"> {describe_ipv4(pkt)}")
            if family == socket.AF_INET and self.sess.established:
                self.tunnel.send(ppp.PROTO_IPV4, pkt)
                self.stats.tx_pkts += 1
                self.stats.tx_bytes += len(pkt)
            else:
                self.stats.dropped += 1          # IPv6 (sin IPV6CP) o reconectando

    def check_dpd(self, now: float) -> None:
        if not self.sess.established or now - self.last_rx < self.dpd_interval:
            return
        if now - self.echo_sent_at < self.dpd_interval:
            return                               # esperando respuesta al último Echo
        if self.echo_unanswered >= self.dpd_max:
            raise LinkDown(f"DPD: {self.dpd_max} LCP Echo-Req sin respuesta "
                           f"({now - self.last_rx:.0f} s sin recibir nada)")
        self.send([(ppp.PROTO_LCP, self.sess.lcp.echo_request())])
        self.echo_sent_at = now
        self.echo_unanswered += 1

    def step(self, timeout: float) -> None:
        if self.force_drop:
            self.force_drop = False
            raise LinkDown("corte forzado del TLS (SIGUSR1)")
        fds = [self.tunnel] + ([self.utun] if self.utun is not None else [])
        if self.tunnel.pending():
            timeout = 0                          # datos ya descifrados en OpenSSL
        r, _, _ = self._select(fds, [], [], timeout)
        if self.tunnel in r or self.tunnel.pending():
            self.from_tunnel()
        if self.utun is not None and self.utun in r:
            self.from_utun()
        now = time.monotonic()
        self.send(self.sess.tick(now))
        if self.sess.terminated:
            raise LinkDown("el servidor terminó el enlace (LCP Term-Req)")
        self.check_dpd(now)
        if self.sess.established and not self.up:
            self.up = True
            first, self.connected_once = not self.connected_once, True
            if first and self.on_established:
                self.on_established(self)

    def run(self, seconds: float | None = None) -> None:
        """Hasta que venza `seconds`, se pida parar o la caída sea definitiva."""
        end = None if seconds is None else time.monotonic() + seconds
        while not self.stop:
            left = 0.5 if end is None else min(0.5, end - time.monotonic())
            if left <= 0:
                return
            try:
                self.step(left)
            except CookieRejected:
                raise
            except (TunnelError, OSError, ppp.PPPError) as e:
                if self.opener is None or not self.connected_once:
                    raise
                self.notify(f"  !!! conexión perdida: {e}")
                if self.on_lost:
                    self.on_lost(self)
                self.reconnect()

    # -- reconexión ---------------------------------------------------------
    def reconnect(self) -> None:
        lost_at = time.time()
        old_ip = self.sess.ipcp.local_ip
        try:
            self.tunnel.close()
        except OSError:
            pass
        attempt = 0
        while not self.stop:
            wait = self.backoff[min(attempt, len(self.backoff) - 1)]
            if time.time() - lost_at + wait > self.reconnect_window:
                raise LinkDown(f"no se pudo reconectar en {self.reconnect_window:.0f} s "
                               "(la cookie ya no sirve: hace falta un login nuevo)")
            if wait:
                self.notify(f"  ... reintento {attempt + 1} en {wait:.0f} s")
                time.sleep(wait)
            attempt += 1
            try:
                self._reopen(old_ip)
            except CookieRejected:
                raise
            except (TunnelError, OSError, ppp.PPPError) as e:
                self.notify(f"  ... intento {attempt} fallido: {e}")
                try:
                    self.tunnel.close()
                except OSError:
                    pass
                continue
            self.reconnects += 1
            new_ip = self.sess.ipcp.local_ip
            self.notify(f"  *** reconectado en {time.time() - lost_at:.1f} s "
                        f"(intento {attempt}; IP {new_ip}"
                        f"{'' if new_ip == old_ip else f', ANTES {old_ip}'})")
            if self.on_reconnected:
                self.on_reconnected(self, old_ip)
            return

    def _reopen(self, old_ip: str) -> None:
        """TLS nuevo + PPP nuevo, misma cookie; vuelve con PPP OPENED."""
        self.tunnel = self.opener()
        self.sess = ppp.PPPSession(old_ip)
        self.up = self.blackhole = False
        self._reset_dpd()
        self.start()
        deadline = time.monotonic() + self.negotiate_timeout
        while not self.sess.established:
            if self.stop:
                return
            if time.monotonic() > deadline:
                raise LinkDown("PPP no llega a OPENED")
            self.step(0.5)

    def shutdown(self, wait: float = 3.0) -> None:
        """Cierre ordenado: LCP Term-Req y esperar Term-Ack (máx. `wait` s)."""
        if self.sess.terminated:
            return
        self.utun = None             # no reenviar más tráfico (quien la creó la cierra)
        self.send(self.sess.terminate())
        end = time.monotonic() + wait
        while not self.sess.lcp.closed and (left := end - time.monotonic()) > 0:
            for proto, payload in self.tunnel.recv_frames(min(left, 0.5)):
                if proto != ppp.PROTO_IPV4:
                    self.log("<", proto, payload)
                    self.send(self.sess.handle(proto, payload, time.monotonic()))
