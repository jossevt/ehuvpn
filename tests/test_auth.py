import unittest
from urllib.parse import parse_qs

from fortivpn.auth import (AuthError, FortiSession, parse_ajax, parse_challenge,
                           parse_config_xml)

CHAL_AJAX = ("ret=6,magic=1-abcdef,actionurl=/remote/logincheck,reqid=1234,portal=,"
             "grpid=0,pid=5701,to=90,is_chal_rsp=1,"
             "chal_msg=Sartu 2FA Kodea/Introducir el código 2FA")
CHAL_HTML = """<html><form action="/remote/logincheck" method="post">
<input type="hidden" name="magic" value="1-xyz">
<input type="hidden" name="username" value="123456">
<input type="hidden" name="reqid" value="999">
<input type="hidden" name="grpid" value="0,5712,1">
<input type="password" name="credential"></form></html>"""
DENIED = "ret=0,redir=/remote/login?&err=sslvpn_login_permission_denied&lang=en"
XML = """<?xml version='1.0' encoding='utf-8'?>
<sslvpn-tunnel ver='2' dtls='1' patch='1'>
  <dtls-config ver='2' heartbeat-interval='3' heartbeat-fail-count='3'/>
  <tunnel-method value='ppp'/><tunnel-method value='tun'/><tunnel-method value='websocket'/>
  <auth-ses check-src-ip='1' tun-connect-without-reauth='1' tun-user-ses-timeout='255'/>
  <ipv4><dns ip='10.10.13.107'/><dns ip='10.10.13.108'/><assigned-addr ipv4='10.254.65.12'/></ipv4>
  <idle-timeout val='300'/><auth-timeout val='86400'/>
</sslvpn-tunnel>"""


class Parsers(unittest.TestCase):
    def test_ajax(self):
        f = parse_ajax(CHAL_AJAX)
        self.assertEqual(f["ret"], "6")
        self.assertEqual(f["portal"], "")
        self.assertEqual(f["chal_msg"], "Sartu 2FA Kodea/Introducir el código 2FA")

    def test_ajax_value_with_comma(self):
        self.assertEqual(parse_ajax("ret=6,chal_msg=hola, adios,to=90")["chal_msg"],
                         "hola, adios")

    def test_challenge_ajax(self):
        c = parse_challenge(CHAL_AJAX)
        self.assertEqual((c.magic, c.reqid, c.grpid, c.timeout),
                         ("1-abcdef", "1234", "0,5701,1", 90))

    def test_challenge_html(self):
        c = parse_challenge(CHAL_HTML)
        self.assertEqual((c.magic, c.reqid, c.grpid), ("1-xyz", "999", "0,5712,1"))

    def test_no_challenge(self):
        self.assertIsNone(parse_challenge(DENIED))

    def test_xml(self):
        c = parse_config_xml(XML)
        self.assertEqual(c.assigned_ipv4, "10.254.65.12")
        self.assertEqual(c.dns, ["10.10.13.107", "10.10.13.108"])
        self.assertTrue(c.full_tunnel and c.dtls and c.check_src_ip)
        self.assertEqual((c.idle_timeout, c.auth_timeout, c.reconnect_window),
                         (300, 86400, 255))
        self.assertEqual(c.tunnel_methods, ["ppp", "tun", "websocket"])


class FakeConn:
    """Imita http.client.HTTPSConnection con respuestas en cola."""

    class R:
        def __init__(self, status, body, headers=()):
            self.status, self.reason = status, "X"
            self._b, self._h = body.encode(), list(headers)

        def read(self): return self._b
        def getheaders(self): return self._h

    def __init__(self, responses):
        self.responses, self.sent = list(responses), []

    def request(self, method, path, body=None, headers=None):
        self.sent.append((method, path, body, headers or {}))

    def getresponse(self): return self.responses.pop(0)
    def close(self): pass


class Flow(unittest.TestCase):
    def test_full_login(self):
        conn = FakeConn([
            FakeConn.R(401, CHAL_AJAX),
            FakeConn.R(200, "ret=1,redir=/sslvpn/portal/index.html",
                       [("Set-Cookie", "SVPNCOOKIE=ABC123; path=/; secure; httponly")]),
            FakeConn.R(200, XML),
            FakeConn.R(200, "", [("Set-Cookie", "SVPNCOOKIE=; path=/")]),
        ])
        s = FortiSession("h", conn=conn)
        s.login("123456", "p@ss,w", lambda ch: " 654321\n")
        self.assertEqual(s.svpncookie, "ABC123")

        step1 = parse_qs(conn.sent[0][2], keep_blank_values=True)
        self.assertEqual(step1["credential"], ["p@ss,w"])
        step2_raw = conn.sent[1][2]
        self.assertIn("grpid=0%2C5701%2C1", step2_raw)
        step2 = parse_qs(step2_raw, keep_blank_values=True)
        self.assertEqual(step2["credential"], ["654321"])
        self.assertEqual(step2["magic"], ["1-abcdef"])
        self.assertNotIn("code", step2)

        cfg, _ = s.get_config()
        self.assertEqual(conn.sent[2][3]["Cookie"], "SVPNCOOKIE=ABC123")
        self.assertEqual(cfg.assigned_ipv4, "10.254.65.12")
        s.logout()
        self.assertEqual(conn.sent[3][1], "/remote/logout")
        self.assertIsNone(s.svpncookie)

    def test_bad_password(self):
        s = FortiSession("h", conn=FakeConn([FakeConn.R(200, DENIED)]))
        with self.assertRaisesRegex(AuthError, "credenciales"):
            s.login("u", "bad", lambda ch: self.fail("no debe pedir OTP"))


class Pinning(unittest.TestCase):
    def test_pinned_connection_uses_ip_but_verifies_name(self):
        import socket as socket_mod
        from unittest import mock
        from fortivpn.auth import PinnedHTTPSConnection
        calls = {}

        class Ctx:
            verify_mode = check_hostname = None  # Python 3.9 los consulta en __init__
            def wrap_socket(self, sock, server_hostname):
                calls["sni"] = server_hostname
                return sock
        with mock.patch.object(socket_mod, "create_connection",
                               lambda addr, timeout: calls.setdefault("addr", addr) or object()):
            c = PinnedHTTPSConnection("vpn2.ehu.eus", 443, "158.227.0.15", context=Ctx())
            c.connect()
        self.assertEqual(calls["addr"], ("158.227.0.15", 443))   # sin DNS
        self.assertEqual(calls["sni"], "vpn2.ehu.eus")            # SNI + certificado

    def test_session_pin_to(self):
        from fortivpn.auth import PinnedHTTPSConnection
        s = FortiSession("vpn2.ehu.eus", conn=FakeConn([]))
        s.pin_to("158.227.0.15")
        self.assertIsInstance(s.conn, PinnedHTTPSConnection)
        self.assertEqual(s.conn.pinned_ip, "158.227.0.15")


class HtmlErrors(unittest.TestCase):
    """Páginas reales de vpn2.ehu.eus al fallar el login (recortadas)."""

    def describe(self, body):
        from fortivpn.auth import Response, _describe_failure
        return _describe_failure(Response(200, "OK", [], body))

    def test_permission_denied(self):
        self.assertIn("credenciales incorrectas", self.describe(
            "<html><!--sslvpnerrmsg=Permission denied.-->"
            "<td id='err_val' title='sslvpn_login_permission_denied' align=\"center\">"))

    def test_locked_out(self):
        self.assertIn("demasiados intentos", self.describe(
            "<html><!--sslvpnerrmsg=Too many bad login attempts. Please try again in a few "
            "minutes.--><h2 id=\"sslvpn_logindisable_errmsg\"></h2>"))


if __name__ == "__main__":
    unittest.main()
