import ssl
import unittest

from fortivpn import ppp
from fortivpn.tunnel import (FrameDecoder, FramingError, Tunnel, TunnelClosed,
                             TunnelError, build_tunnel_request, encode_frame)

# LCP Conf-Req id=1: MRU=1354, Magic=0x1a2b3c4d
LCP_CONFREQ = bytes.fromhex("01 01 000e 01 04 054a 05 06 1a2b3c4d")


class Framing(unittest.TestCase):
    def test_encode_layout(self):
        f = encode_frame(ppp.PROTO_LCP, LCP_CONFREQ)
        # total = 6 + (2 + 14) = 22 ; plen = 16
        self.assertEqual(f[:8].hex(), "00165050" "0010" "c021")
        self.assertEqual(f[8:], LCP_CONFREQ)

    def test_roundtrip_byte_by_byte(self):
        stream = encode_frame(ppp.PROTO_LCP, LCP_CONFREQ) + encode_frame(0x0021, b"x" * 40)
        dec, got = FrameDecoder(), []
        for b in stream:                     # TLS puede trocear donde quiera
            got += dec.feed(bytes([b]))
        self.assertEqual(got, [(ppp.PROTO_LCP, LCP_CONFREQ), (0x0021, b"x" * 40)])
        self.assertEqual(dec.buf, b"")

    def test_two_frames_one_chunk(self):
        stream = encode_frame(1, b"a") + encode_frame(2, b"bb")
        self.assertEqual(FrameDecoder().feed(stream), [(1, b"a"), (2, b"bb")])

    def test_bad_magic(self):
        with self.assertRaisesRegex(FramingError, "magic"):
            FrameDecoder().feed(bytes.fromhex("0016 4141 0010 c021"))

    def test_bad_lengths(self):
        with self.assertRaisesRegex(FramingError, "longitudes"):
            FrameDecoder().feed(bytes.fromhex("0020 5050 0010 c021"))

    def test_request(self):
        r = build_tunnel_request("vpn2.ehu.eus", "ABC")
        self.assertTrue(r.startswith(b"GET /remote/sslvpn-tunnel HTTP/1.1\r\n"))
        self.assertIn(b"\r\nCookie: SVPNCOOKIE=ABC\r\n", r)
        self.assertTrue(r.endswith(b"\r\n\r\n"))


class FakeSock:
    """Socket TLS no bloqueante simulado. None en la cola = 'no hay datos aún'."""
    def __init__(self, chunks): self.chunks, self.sent = list(chunks), b""
    def setblocking(self, b): pass
    def pending(self): return 0

    def recv(self, n):
        if not self.chunks:
            return b""                       # EOF
        c = self.chunks.pop(0)
        if c is None:
            raise ssl.SSLWantReadError()
        return c

    def send(self, data):                    # envíos parciales, como TLS real
        n = min(len(data), 5)
        self.sent += bytes(data[:n])
        return n


class Reader(unittest.TestCase):
    def test_partial_reads_then_close(self):
        f = encode_frame(ppp.PROTO_LCP, LCP_CONFREQ)
        tun = Tunnel(FakeSock([f[:5], None, f[5:] + f[:3], None, f[3:]]))
        self.assertEqual(tun.read_available(), [])        # media cabecera
        self.assertEqual(len(tun.read_available()), 1)
        self.assertEqual(len(tun.read_available()), 1)    # trama + EOF detectado
        with self.assertRaises(TunnelClosed):
            tun.read_available()

    def test_send_handles_partial_writes(self):
        sock = FakeSock([])
        Tunnel(sock).send(ppp.PROTO_LCP, LCP_CONFREQ)
        self.assertEqual(sock.sent, encode_frame(ppp.PROTO_LCP, LCP_CONFREQ))

    def test_http_instead_of_ppp(self):
        tun = Tunnel(FakeSock([b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"]))
        with self.assertRaisesRegex(TunnelError, "403"):
            tun.read_available()


class Describe(unittest.TestCase):
    def test_lcp_confreq(self):
        self.assertEqual(ppp.describe(ppp.PROTO_LCP, LCP_CONFREQ),
                         "LCP Conf-Req id=1 MRU=1354 Magic=0x1a2b3c4d")

    def test_ipcp(self):
        pkt = bytes.fromhex("01 07 000a 03 06 0a000814")
        self.assertEqual(ppp.describe(ppp.PROTO_IPCP, pkt), "IPCP Conf-Req id=7 IP=10.0.8.20")

    def test_echo(self):
        pkt = bytes.fromhex("09 02 0008 deadbeef")
        self.assertEqual(ppp.describe(ppp.PROTO_LCP, pkt), "LCP Echo-Req id=2 Magic=0xdeadbeef")

    def test_build_conf_req(self):
        self.assertEqual(ppp.lcp_conf_req(1, bytes.fromhex("1a2b3c4d")), LCP_CONFREQ)

    def test_malformed(self):
        self.assertIn("malformado", ppp.describe(ppp.PROTO_LCP, bytes.fromhex("01 01 00ff")))


if __name__ == "__main__":
    unittest.main()
