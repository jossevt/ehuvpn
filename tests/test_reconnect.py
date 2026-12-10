"""Fase 6: DPD y reconexión contra un FortiGate simulado (sin red, tiempos cortos)."""

import socket
import unittest

from fortivpn import ppp
from fortivpn.ppp import (CONF_ACK, CONF_REQ, ECHO_REP, ECHO_REQ, PROTO_IPCP, PROTO_IPV4,
                          PROTO_LCP, build_cp, build_options, parse_cp)
from fortivpn.tunnel import CookieRejected, TunnelClosed
from fortivpn.vpn import Link, LinkDown

PKT = bytes.fromhex("4500001c00000000400100000afe410b0a0a0d6b") + bytes(8)


class FakeServer:
    """Túnel que responde como vpn2.ehu.eus: Conf-Req + Conf-Ack, IP 10.0.8.20.

    deaf=True: no contesta a los Echo (enlace muerto sin cierre TCP).
    """

    def __init__(self, deaf=False, assign_ip=None):
        self.inbox, self.sent, self.closed = [], [], False
        self.deaf, self.assign_ip = deaf, assign_ip

    def send(self, proto, payload):
        if self.closed:
            raise OSError("socket cerrado")
        self.sent.append((proto, payload))
        if proto not in (PROTO_LCP, PROTO_IPCP):
            return
        p = parse_cp(payload)
        if p.code == CONF_REQ and proto == PROTO_LCP:
            self.inbox += [(PROTO_LCP, build_cp(CONF_REQ, 1, build_options([(5, b"\x09\x09\x09\x09")]))),
                           (PROTO_LCP, build_cp(CONF_ACK, p.ident, p.data))]
        elif p.code == CONF_REQ and proto == PROTO_IPCP:
            self.inbox.append((PROTO_IPCP, build_cp(CONF_REQ, 1, build_options([(3, bytes([10, 0, 8, 20]))]))))
            if self.assign_ip:                       # el servidor impone otra IP (Nak)
                self.inbox.append((PROTO_IPCP, build_cp(ppp.CONF_NAK, p.ident,
                                                        build_options([(3, self.assign_ip)]))))
                self.assign_ip = None
            else:
                self.inbox.append((PROTO_IPCP, build_cp(CONF_ACK, p.ident, p.data)))
        elif p.code == ECHO_REQ and not self.deaf:
            self.inbox.append((PROTO_LCP, build_cp(ECHO_REP, p.ident, b"\x09\x09\x09\x09")))

    def read_available(self):
        if self.closed:
            raise TunnelClosed("cerrado")
        out, self.inbox = self.inbox, []
        return out

    def pending(self):
        return bool(self.inbox)

    def close(self):
        self.closed = True


class FakeUtun:
    def __init__(self): self.written = []
    def read_packets(self): return []
    def write(self, pkt, family): self.written.append(pkt); return True


def fake_select(r, w, x, timeout):
    return [f for f in r if getattr(f, "inbox", None)], [], []


def make_link(server, opener=None, **kw):
    params = dict(dpd_interval=0.02, dpd_max=2, backoff=(0, 0.01), reconnect_window=5,
                  negotiate_timeout=1, notify=lambda m: None)
    params.update(kw)
    link = Link(server, ppp.PPPSession("10.254.65.13"), FakeUtun(), opener=opener, **params)
    link._select = fake_select
    link.start()
    for _ in range(5):
        link.step(0)
    assert link.sess.established and link.connected_once
    return link


class DPDTests(unittest.TestCase):
    def test_echo_sent_when_idle_and_answered(self):
        server = FakeServer()
        link = make_link(server)
        import time
        for _ in range(20):
            time.sleep(0.01)
            link.step(0)
        echoes = [p for proto, p in server.sent if proto == PROTO_LCP and parse_cp(p).code == ECHO_REQ]
        self.assertGreaterEqual(len(echoes), 1)          # mandamos Echo en silencio...
        self.assertLessEqual(link.echo_unanswered, 1)    # ...y las respuestas lo resetean
        # el Echo lleva nuestro Magic (RFC 1661 §5.8)
        self.assertEqual(parse_cp(echoes[0]).data, link.sess.lcp.magic)

    def test_dead_peer_detected(self):
        link = make_link(FakeServer(deaf=True))
        import time
        with self.assertRaisesRegex(LinkDown, "DPD"):
            for _ in range(100):
                time.sleep(0.01)
                link.step(0)

    def test_traffic_counts_as_alive(self):
        server = FakeServer(deaf=True)
        link = make_link(server)
        import time
        for _ in range(30):                              # datos continuos, sin Echo-Rep
            server.inbox.append((PROTO_IPV4, PKT))
            time.sleep(0.005)
            link.step(0)
        self.assertEqual(link.echo_unanswered, 0)


class ReconnectTests(unittest.TestCase):
    def test_reconnect_after_tls_drop(self):
        servers = [FakeServer()]
        link = make_link(servers[0], opener=lambda: servers.append(FakeServer()) or servers[-1])
        servers[0].close()                               # se cae el TLS
        link.stop = False

        def stop_after_reconnect(link_, old_ip):
            link_.stop = True
        link.on_reconnected = stop_after_reconnect
        events = []
        link.on_lost = lambda l: events.append(("lost", l.reconnects))   # icono -> "reconectando"
        link.run()                                       # detecta, reconecta y para
        self.assertEqual(events, [("lost", 0)])
        self.assertEqual(link.reconnects, 1)
        self.assertIs(link.tunnel, servers[1])
        self.assertTrue(link.sess.established)
        self.assertEqual(link.sess.ipcp.local_ip, "10.254.65.13")   # pide la misma IP
        # el tráfico vuelve a fluir por el túnel nuevo
        servers[1].inbox.append((PROTO_IPV4, PKT))
        link.step(0)
        self.assertEqual(link.utun.written[-1], PKT)

    def test_retries_until_server_back(self):
        attempts = []

        def opener():
            attempts.append(1)
            if len(attempts) < 3:
                raise OSError("Network is unreachable")      # wifi aún caída
            return FakeServer()
        link = make_link(FakeServer(), opener=opener)
        link.on_reconnected = lambda l, ip: setattr(l, "stop", True)
        link.force_drop = True                           # SIGUSR1
        link.run()
        self.assertEqual((len(attempts), link.reconnects), (3, 1))

    def test_cookie_rejected_is_final(self):
        def opener():
            raise CookieRejected("HTTP/1.1 403")
        link = make_link(FakeServer(), opener=opener)
        link.force_drop = True
        with self.assertRaises(CookieRejected):
            link.run()

    def test_window_exhausted(self):
        def opener():
            raise OSError("Network is unreachable")
        link = make_link(FakeServer(), opener=opener, reconnect_window=0.05,
                         backoff=(0, 0.02))
        link.force_drop = True
        with self.assertRaisesRegex(LinkDown, "no se pudo reconectar"):
            link.run()

    def test_server_term_req_triggers_reconnect(self):
        servers = [FakeServer()]
        link = make_link(servers[0], opener=lambda: servers.append(FakeServer()) or servers[-1])
        link.on_reconnected = lambda l, ip: setattr(l, "stop", True)
        servers[0].inbox.append((PROTO_LCP, build_cp(ppp.TERM_REQ, 7)))
        link.run()
        self.assertEqual(link.reconnects, 1)

    def test_no_reconnect_without_opener(self):
        link = make_link(FakeServer())
        link.force_drop = True
        with self.assertRaises(LinkDown):
            link.run()

    def test_new_ip_reported(self):
        servers = [FakeServer()]
        seen = []
        link = make_link(servers[0], opener=lambda: servers.append(
            FakeServer(assign_ip=bytes([10, 254, 65, 99]))) or servers[-1])

        def on_rec(l, old_ip):
            seen.append((old_ip, l.sess.ipcp.local_ip))
            l.stop = True
        link.on_reconnected = on_rec
        link.force_drop = True
        link.run()
        self.assertEqual(seen, [("10.254.65.13", "10.254.65.99")])


if __name__ == "__main__":
    unittest.main()
