"""Negociación PPP contra un 'servidor' simulado con lo observado en vpn2.ehu.eus."""

import unittest

from fortivpn import ppp
from fortivpn.ppp import (CONF_ACK, CONF_NAK, CONF_REJ, CONF_REQ, ECHO_REP, ECHO_REQ,
                          PROTO_IPCP, PROTO_LCP, PROTO_REJ, TERM_ACK, TERM_REQ,
                          PPPSession, build_cp, build_options, parse_cp, parse_options)

SERVER_MAGIC = bytes.fromhex("a5c11f57")
SERVER_IP = bytes([10, 0, 8, 20])


def codes(frames):
    return [(proto, parse_cp(p).code) for proto, p in frames]


def lcp_ack_for(frames):
    """Conf-Ack del servidor a nuestro último LCP Conf-Req."""
    req = parse_cp([p for proto, p in frames if proto == PROTO_LCP][-1])
    return build_cp(CONF_ACK, req.ident, req.data)


def open_lcp(s: PPPSession):
    out = s.start(0)
    # Igual que el servidor real: su Conf-Req (solo Magic) y el Ack al nuestro
    out2 = s.handle(PROTO_LCP, build_cp(CONF_REQ, 1, build_options([(5, SERVER_MAGIC)])), 0.1)
    out3 = s.handle(PROTO_LCP, lcp_ack_for(out), 0.1)
    return out, out2, out3


class LCPTests(unittest.TestCase):
    def test_start_sends_conf_req(self):
        s = PPPSession("10.254.65.11")
        (proto, pkt), = s.start(0)
        p = parse_cp(pkt)
        self.assertEqual((proto, p.code), (PROTO_LCP, CONF_REQ))
        opts = dict(parse_options(p.data))
        self.assertEqual(int.from_bytes(opts[1], "big"), 1354)
        self.assertEqual(len(opts[5]), 4)

    def test_open_like_real_server(self):
        s = PPPSession("10.254.65.11")
        _, out2, out3 = open_lcp(s)
        self.assertEqual(codes(out2), [(PROTO_LCP, CONF_ACK)])
        self.assertTrue(s.lcp.opened)
        self.assertEqual(s.lcp.peer_magic, SERVER_MAGIC)
        self.assertEqual(s.lcp.peer_mru, 1500)       # no mandó MRU
        # Al abrir LCP arranca IPCP pidiendo la IP del XML
        (proto, pkt), = out3
        p = parse_cp(pkt)
        self.assertEqual((proto, p.code), (PROTO_IPCP, CONF_REQ))
        self.assertEqual(parse_options(p.data), [(3, bytes([10, 254, 65, 11]))])

    def test_reject_pfc_acfc(self):
        s = PPPSession()
        s.start(0)
        req = build_cp(CONF_REQ, 7, build_options([(5, SERVER_MAGIC), (7, b""), (8, b"")]))
        (proto, pkt), = s.handle(PROTO_LCP, req, 0)
        p = parse_cp(pkt)
        self.assertEqual((p.code, p.ident), (CONF_REJ, 7))
        self.assertEqual(parse_options(p.data), [(7, b""), (8, b"")])
        self.assertFalse(s.lcp.ack_sent)

    def test_nak_mru_changes_our_request(self):
        s = PPPSession()
        first = parse_cp(s.start(0)[0][1])
        nak = build_cp(CONF_NAK, first.ident, build_options([(1, (1300).to_bytes(2, "big"))]))
        (proto, pkt), = s.handle(PROTO_LCP, nak, 0)
        p = parse_cp(pkt)
        self.assertNotEqual(p.ident, first.ident)
        self.assertEqual(dict(parse_options(p.data))[1], (1300).to_bytes(2, "big"))

    def test_stale_ack_ignored(self):
        s = PPPSession()
        first = parse_cp(s.start(0)[0][1])
        s.handle(PROTO_LCP, build_cp(CONF_ACK, (first.ident + 5) & 0xFF, first.data), 0)
        self.assertFalse(s.lcp.ack_rcvd)

    def test_retransmit_and_give_up(self):
        s = PPPSession()
        first = parse_cp(s.start(0)[0][1])
        self.assertEqual(s.tick(1.0), [])
        (proto, pkt), = s.tick(3.0)
        self.assertEqual(parse_cp(pkt).ident, first.ident)   # misma petición, mismo id
        t = 3.0
        with self.assertRaises(ppp.PPPError):
            for _ in range(20):
                t += 3
                s.tick(t)

    def test_echo_reply_with_our_magic(self):
        s = PPPSession()
        open_lcp(s)
        out = s.handle(PROTO_LCP, build_cp(ECHO_REQ, 42, SERVER_MAGIC + b"xy"), 1)
        (proto, pkt), = out
        p = parse_cp(pkt)
        self.assertEqual((p.code, p.ident), (ECHO_REP, 42))
        self.assertEqual(p.data, s.lcp.magic + b"xy")

    def test_term_req(self):
        s = PPPSession()
        open_lcp(s)
        (proto, pkt), = s.handle(PROTO_LCP, build_cp(TERM_REQ, 9), 1)
        self.assertEqual(parse_cp(pkt).code, TERM_ACK)
        self.assertTrue(s.terminated)

    def test_protocol_reject_ipv6cp(self):
        s = PPPSession()
        open_lcp(s)
        ipv6cp = build_cp(CONF_REQ, 1, build_options([(1, bytes(8))]))
        (proto, pkt), = s.handle(ppp.PROTO_IPV6CP, ipv6cp, 1)
        p = parse_cp(pkt)
        self.assertEqual((proto, p.code), (PROTO_LCP, PROTO_REJ))
        self.assertEqual(p.data[:2], b"\x80\x57")


class IPCPTests(unittest.TestCase):
    def test_full_negotiation(self):
        s = PPPSession("10.254.65.11")
        _, _, out3 = open_lcp(s)
        ipcp_req = parse_cp(out3[0][1])
        out = s.handle(PROTO_IPCP, build_cp(CONF_REQ, 1, build_options([(3, SERVER_IP)])), 1)
        self.assertEqual(codes(out), [(PROTO_IPCP, CONF_ACK)])
        self.assertFalse(s.established)
        s.handle(PROTO_IPCP, build_cp(CONF_ACK, ipcp_req.ident, ipcp_req.data), 1)
        self.assertTrue(s.established)
        self.assertEqual((s.ipcp.local_ip, s.ipcp.peer_ip), ("10.254.65.11", "10.0.8.20"))

    def test_nak_assigns_ip(self):
        s = PPPSession(None)                         # pedimos 0.0.0.0
        _, _, out3 = open_lcp(s)
        req = parse_cp(out3[0][1])
        nak = build_cp(CONF_NAK, req.ident, build_options([(3, bytes([10, 254, 65, 99]))]))
        (proto, pkt), = s.handle(PROTO_IPCP, nak, 1)
        self.assertEqual(parse_options(parse_cp(pkt).data), [(3, bytes([10, 254, 65, 99]))])
        self.assertEqual(s.ipcp.local_ip, "10.254.65.99")

    def test_reject_vj_compression(self):
        s = PPPSession("10.254.65.11")
        open_lcp(s)
        req = build_cp(CONF_REQ, 3, build_options([(3, SERVER_IP), (2, b"\x00\x2d\x0f\x01")]))
        (proto, pkt), = s.handle(PROTO_IPCP, req, 1)
        self.assertEqual(parse_cp(pkt).code, CONF_REJ)

    def test_ipcp_before_lcp_open_is_kept(self):
        s = PPPSession("10.254.65.11")
        out = s.start(0)
        # IPCP del servidor llega antes de que LCP esté OPENED
        self.assertEqual(s.handle(PROTO_IPCP,
                                  build_cp(CONF_REQ, 1, build_options([(3, SERVER_IP)])), 0), [])
        s.handle(PROTO_LCP, build_cp(CONF_REQ, 1, build_options([(5, SERVER_MAGIC)])), 0)
        out = s.handle(PROTO_LCP, lcp_ack_for(out), 0)
        self.assertEqual(codes(out), [(PROTO_IPCP, CONF_REQ), (PROTO_IPCP, CONF_ACK)])
        self.assertEqual(s.ipcp.peer_ip, "10.0.8.20")


if __name__ == "__main__":
    unittest.main()
