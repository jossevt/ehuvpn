"""Bucle de reenvío (fase 4) con túnel y utun simulados (sin select ni root)."""

import socket
import unittest

from fortivpn import ppp
from fortivpn.ppp import CONF_ACK, CONF_REQ, PROTO_IPCP, PROTO_IPV4, PROTO_LCP, \
    build_cp, build_options, parse_cp
from fortivpn.vpn import Link

PKT = bytes.fromhex("4500001c00000000400100000afe410b0a0a0d6b") + b"\x08\x00\xf7\xff\x00\x00\x00\x00"


class FakeTunnel:
    def __init__(self): self.inbox, self.sent = [], []
    def send(self, proto, payload): self.sent.append((proto, payload))
    def read_available(self):
        out, self.inbox = self.inbox, []
        return out
    def pending(self): return False


class FakeUtun:
    def __init__(self): self.inbox, self.written = [], []
    def read_packets(self):
        out, self.inbox = self.inbox, []
        return out
    def write(self, pkt, family): self.written.append((family, pkt)); return True


def establish(link: Link, tunnel: FakeTunnel):
    link.start()
    lcp_req = parse_cp(tunnel.sent[-1][1])
    tunnel.inbox = [(PROTO_LCP, build_cp(CONF_REQ, 1, build_options([(5, b"\x01\x02\x03\x04")]))),
                    (PROTO_LCP, build_cp(CONF_ACK, lcp_req.ident, lcp_req.data))]
    link.from_tunnel()
    ipcp_req = parse_cp(tunnel.sent[-1][1])
    tunnel.inbox = [(PROTO_IPCP, build_cp(CONF_REQ, 1, build_options([(3, bytes([10, 0, 8, 20]))]))),
                    (PROTO_IPCP, build_cp(CONF_ACK, ipcp_req.ident, ipcp_req.data))]
    link.from_tunnel()


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.tunnel, self.utun = FakeTunnel(), FakeUtun()
        self.link = Link(self.tunnel, ppp.PPPSession("10.254.65.11"), self.utun)

    def test_ipv4_dropped_before_opened(self):
        self.tunnel.inbox = [(PROTO_IPV4, PKT)]
        self.link.from_tunnel()
        self.assertEqual(self.utun.written, [])
        self.assertEqual(self.link.stats.dropped, 1)

    def test_forwarding_both_ways(self):
        establish(self.link, self.tunnel)
        self.assertTrue(self.link.sess.established)
        # servidor -> utun
        self.tunnel.inbox = [(PROTO_IPV4, PKT)]
        self.link.from_tunnel()
        self.assertEqual(self.utun.written, [(socket.AF_INET, PKT)])
        # utun -> servidor (el IPv6 se descarta: no hay IPV6CP)
        n = len(self.tunnel.sent)
        self.utun.inbox = [(socket.AF_INET, PKT), (socket.AF_INET6, b"\x60" + bytes(39))]
        self.link.from_utun()
        self.assertEqual(self.tunnel.sent[n:], [(PROTO_IPV4, PKT)])
        s = self.link.stats
        self.assertEqual((s.rx_pkts, s.tx_pkts, s.dropped), (1, 1, 1))

    def test_echo_answered_inside_loop(self):
        establish(self.link, self.tunnel)
        self.tunnel.inbox = [(PROTO_LCP, build_cp(ppp.ECHO_REQ, 5, b"\x01\x02\x03\x04"))]
        self.link.from_tunnel()
        proto, pkt = self.tunnel.sent[-1]
        self.assertEqual((proto, parse_cp(pkt).code), (PROTO_LCP, ppp.ECHO_REP))


class DescribeTests(unittest.TestCase):
    def test_icmp(self):
        from fortivpn.vpn import describe_ipv4
        self.assertEqual(describe_ipv4(PKT), "ICMP 10.254.65.11 -> 10.10.13.107 len=28")

    def test_tcp_syn(self):
        from fortivpn.vpn import describe_ipv4
        hdr = bytes.fromhex("45000028000040004006000a0afe410b01020304")
        tcp = bytes.fromhex("c35001bb00000000000000005002ffff00000000")
        self.assertEqual(describe_ipv4(hdr + tcp),
                         "TCP 10.254.65.11:50000 -> 1.2.3.4:443 len=40 [S]")


class DNSTests(unittest.TestCase):
    def test_query_and_parse(self):
        from fortivpn.selftest import build_query, parse_response
        q = build_query("www.ehu.eus", 0x1234)
        self.assertEqual(q[12:], b"\x03www\x03ehu\x03eus\x00\x00\x01\x00\x01")
        # respuesta: cabecera (QR, RD, RA) + pregunta + 1 respuesta con puntero a 0x0c
        resp = (bytes.fromhex("1234 8180 0001 0001 0000 0000") + q[12:] +
                bytes.fromhex("c00c 0001 0001 0000a8c0 0004 9ee3 0041"))
        self.assertEqual(parse_response(resp, 0x1234), (0, ["158.227.0.65"]))

    def test_refused(self):
        from fortivpn.selftest import build_query, parse_response
        q = build_query("ifconfig.me", 7)
        resp = bytes.fromhex("0007 8185 0001 0000 0000 0000") + q[12:]
        self.assertEqual(parse_response(resp, 7), (5, []))


if __name__ == "__main__":
    unittest.main()
