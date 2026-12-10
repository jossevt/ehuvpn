"""
Fase 1: autenticación contra la VPN SSL de FortiGate (UPV/EHU).

Capas implicadas:
    TCP (443)  ->  TLS (ssl.SSLContext, verificación con las CA del sistema)
               ->  HTTP/1.1 (http.client, conexión persistente keep-alive)

Flujo:
    1. POST /remote/logincheck  usuario + contraseña      -> 401 + desafío 2FA (ret=6)
    2. POST /remote/logincheck  magic/reqid/grpid + OTP   -> 200 + Set-Cookie SVPNCOOKIE
    3. GET  /remote/fortisslvpn_xml?dual_stack=1           -> XML con la config del túnel
    4. GET  /remote/logout                                 -> invalida la cookie

Solo biblioteca estándar, a propósito: así se ve cada cabecera.
"""

from __future__ import annotations

import html
import http.client
import os
import re
import socket
import ssl
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from urllib.parse import urlencode

USER_AGENT = "Mozilla/5.0 SV1"  # mismo que usan openfortivpn/openconnect


class AuthError(Exception):
    pass


def tls_context() -> ssl.SSLContext:
    """Contexto TLS común (login y túnel): verifica cadena y nombre (SNI = host)."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# --------------------------------------------------------------------------
# Parseo de respuestas de /remote/logincheck
# --------------------------------------------------------------------------

# La respuesta ajax es "k=v,k=v,...". Un valor (p. ej. chal_msg) podría llevar
# comas, así que solo partimos en las comas seguidas de "clave=".
_AJAX_SPLIT = re.compile(r",(?=[A-Za-z_][A-Za-z0-9_]*=)")


def parse_ajax(body: str) -> dict[str, str]:
    """'ret=6,magic=1-abc,...' -> {'ret': '6', 'magic': '1-abc', ...}"""
    out: dict[str, str] = {}
    for part in _AJAX_SPLIT.split(body.strip()):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v
    return out


class _HiddenInputs(HTMLParser):
    """Recoge <input type=hidden name=... value=...> de la variante HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.fields: dict[str, str] = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if a.get("type", "").lower() == "hidden" and "name" in a:
            self.fields[a["name"]] = a.get("value", "")


def parse_html_hidden(body: str) -> dict[str, str]:
    p = _HiddenInputs()
    p.feed(body)
    return p.fields


@dataclass
class Challenge:
    """Datos necesarios para contestar al desafío 2FA."""
    magic: str
    reqid: str
    grpid: str          # ya en formato "grpid,pid,1"
    message: str = ""
    timeout: int | None = None


def parse_challenge(body: str) -> Challenge | None:
    """Extrae el desafío de cualquiera de las dos variantes (ajax o HTML)."""
    if "<" in body:  # variante HTML con campos ocultos
        f = parse_html_hidden(body)
        if "magic" not in f:
            return None
        return Challenge(magic=f["magic"], reqid=f.get("reqid", ""),
                         grpid=f.get("grpid", ""))
    f = parse_ajax(body)
    if f.get("ret") != "6" and f.get("is_chal_rsp") != "1":
        return None
    # En ajax llegan por separado: grpid=0, pid=5701  ->  "0,5701,1"
    grpid = f"{f.get('grpid', '0')},{f.get('pid', '')},1"
    to = f.get("to")
    return Challenge(magic=f.get("magic", ""), reqid=f.get("reqid", ""),
                     grpid=grpid, message=f.get("chal_msg", ""),
                     timeout=int(to) if to and to.isdigit() else None)


# --------------------------------------------------------------------------
# Parseo del XML de configuración
# --------------------------------------------------------------------------

@dataclass
class TunnelConfig:
    assigned_ipv4: str | None = None
    dns: list[str] = field(default_factory=list)
    routes: list[tuple[str, str]] = field(default_factory=list)  # (ip, máscara)
    dtls: bool = False
    tunnel_methods: list[str] = field(default_factory=list)
    idle_timeout: int | None = None
    auth_timeout: int | None = None
    reconnect_window: int | None = None   # tun-user-ses-timeout
    check_src_ip: bool = False

    @property
    def full_tunnel(self) -> bool:
        return not self.routes


def parse_config_xml(xml_text: str) -> TunnelConfig:
    root = ET.fromstring(xml_text)
    c = TunnelConfig()
    c.dtls = root.get("dtls") == "1"
    c.tunnel_methods = [e.get("value", "") for e in root.iter("tunnel-method")]
    ipv4 = root.find("ipv4")
    if ipv4 is not None:
        a = ipv4.find("assigned-addr")
        if a is not None:
            c.assigned_ipv4 = a.get("ipv4")
        c.dns = [d.get("ip") for d in ipv4.iter("dns") if d.get("ip")]
        # Rutas split (si las hubiera): <split-tunnel-info><addr ip= mask=/>
        c.routes = [(r.get("ip"), r.get("mask"))
                    for r in ipv4.iter("addr") if r.get("ip")]
    for tag, attr in (("idle-timeout", "idle_timeout"), ("auth-timeout", "auth_timeout")):
        e = root.find(tag)
        if e is not None and e.get("val", "").isdigit():
            setattr(c, attr, int(e.get("val")))
    s = root.find("auth-ses")
    if s is not None:
        c.check_src_ip = s.get("check-src-ip") == "1"
        t = s.get("tun-user-ses-timeout", "")
        c.reconnect_window = int(t) if t.isdigit() else None
    return c


# --------------------------------------------------------------------------
# Cliente HTTP sobre TLS
# --------------------------------------------------------------------------

class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS a una IP fija sin resolver el nombre; SNI y certificado siguen
    usando `host`. Necesario al reconectar: el DNS apunta a la VPN caída."""

    def __init__(self, host: str, port: int, ip: str, **kw) -> None:
        super().__init__(host, port, **kw)
        self.pinned_ip = ip

    def connect(self) -> None:
        raw = socket.create_connection((self.pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclass
class Response:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: str


class FortiSession:
    def __init__(self, host: str, port: int = 443, *, verbose: bool = False,
                 conn: http.client.HTTPConnection | None = None):
        self.host, self.port, self.verbose = host, port, verbose
        self.cookies: dict[str, str] = {}
        if conn is None:
            conn = http.client.HTTPSConnection(host, port, context=tls_context(),
                                               timeout=30)
        self.conn = conn

    def pin_to(self, ip: str) -> None:
        """A partir de ahora, conectar siempre a `ip` (ver PinnedHTTPSConnection)."""
        self.conn.close()
        self.conn = PinnedHTTPSConnection(self.host, self.port, ip,
                                          context=tls_context(), timeout=15)

    # -- transporte ---------------------------------------------------------

    def request(self, method: str, path: str, form: dict[str, str] | None = None) -> Response:
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        body = None
        if form is not None:
            body = urlencode(form)   # ',' -> %2C, '@' -> %40, etc.
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())

        self._log(f"> {method} {path}")
        try:
            self.conn.request(method, path, body=body, headers=headers)
            r = self.conn.getresponse()
        except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError):
            # El servidor cerró la conexión keep-alive por inactividad (p. ej.
            # mientras estábamos en el túnel). Solo reintentamos GET: un POST
            # de logincheck repetido podría gastar el OTP.
            if method != "GET":
                raise
            self._log("  (conexión keep-alive cerrada por el servidor; reconectando)")
            self.conn.close()
            self.conn.request(method, path, body=body, headers=headers)
            r = self.conn.getresponse()
        raw = r.read()  # hay que leerlo entero para reutilizar la conexión
        hdrs = r.getheaders()
        self._store_cookies(hdrs)
        text = raw.decode("utf-8", "replace")
        self._log(f"< {r.status} {r.reason} ({len(raw)} bytes)")
        return Response(r.status, r.reason, hdrs, text)

    def _store_cookies(self, headers: list[tuple[str, str]]) -> None:
        for name, value in headers:
            if name.lower() != "set-cookie":
                continue
            sc = SimpleCookie()
            sc.load(value)
            for k, morsel in sc.items():
                if morsel.value:
                    self.cookies[k] = morsel.value
                else:                       # el servidor borra la cookie
                    self.cookies.pop(k, None)

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(msg)

    @property
    def svpncookie(self) -> str | None:
        return self.cookies.get("SVPNCOOKIE")

    # -- pasos del protocolo ------------------------------------------------

    def login(self, username: str, password: str, get_otp) -> None:
        """get_otp(challenge) -> str: se llama solo si hay desafío 2FA."""
        base = {"realm": "", "ajax": "1", "just_logged_in": "1"}

        # Paso 1
        r = self.request("POST", "/remote/logincheck",
                         {"username": username, "credential": password, **base})
        if self.svpncookie:
            return  # sin 2FA
        ch = parse_challenge(r.body)
        if ch is None:
            raise AuthError(_describe_failure(r))

        # Paso 2
        otp = get_otp(ch).strip()
        r = self.request("POST", "/remote/logincheck", {
            "magic": ch.magic, "username": username, "reqid": ch.reqid,
            "grpid": ch.grpid, "credential": otp, **base})
        if not self.svpncookie:
            raise AuthError(_describe_failure(r))

    def request_allocation(self) -> None:
        """Como openfortivpn antes del túnel: /remote/fortisslvpn, que en algunos
        FortiGate reserva la IP del túnel. (/remote/index da 403 en la UPV/EHU.)"""
        self.request("GET", "/remote/fortisslvpn")

    def get_config(self) -> tuple[TunnelConfig, str]:
        r = self.request("GET", "/remote/fortisslvpn_xml?dual_stack=1")
        if r.status != 200 or "<sslvpn-tunnel" not in r.body:
            raise AuthError(f"config no disponible: HTTP {r.status}")
        return parse_config_xml(r.body), r.body

    def logout(self) -> None:
        if self.svpncookie:
            try:
                self.request("GET", "/remote/logout")
            finally:
                self.cookies.pop("SVPNCOOKIE", None)

    def close(self) -> None:
        self.conn.close()


def _describe_failure(r: Response) -> str:
    f = parse_ajax(r.body) if "<" not in r.body else {}
    redir = f.get("redir", "")
    if "permission_denied" in redir:
        return "credenciales incorrectas, OTP inválido/caducado o bloqueo temporal"
    if "msg=400" in redir:
        return "el servidor rechazó el formato de la petición (400)"
    if "<" in r.body:
        # Variante HTML (vpn2.ehu.eus): el motivo va en un comentario
        # <!--sslvpnerrmsg=...--> y/o en title='sslvpn_login_...'.
        msg = re.search(r"<!--sslvpnerrmsg=(.*?)-->", r.body, re.S)
        key = re.search(r"title='(sslvpn_[a-z_]+)", r.body)
        k = key.group(1) if key else ""
        m = msg.group(1).strip() if msg else ""
        if "logindisable" in r.body or "too many bad login" in m.lower():
            return ("bloqueado por demasiados intentos fallidos: espera unos minutos "
                    f"antes de volver a probar (servidor: {m or k})")
        if "permission_denied" in k or m.lower().startswith("permission denied"):
            return ("credenciales incorrectas o OTP inválido/caducado "
                    f"(servidor: {m or k})")
        dump = _dump_body(r.body)
        return (f"respuesta inesperada: HTTP {r.status}, página HTML: "
                f"{html_text(r.body)[:300]!r}" + (f"\n  (página completa en {dump})" if dump else ""))
    return f"respuesta inesperada: HTTP {r.status} {r.body[:200]!r}"


def html_text(body: str) -> str:
    """Título + texto visible de una página (sin <script>/<style>), compactado."""
    import re as _re
    title = _re.search(r"<title[^>]*>(.*?)</title>", body, _re.S | _re.I)
    text = _re.sub(r"<(script|style)\b.*?</\1>", " ", body, flags=_re.S | _re.I)
    text = _re.sub(r"<[^>]+>", " ", text)
    text = " ".join(html.unescape(text).split())
    t = " ".join(html.unescape(title.group(1)).split()) if title else ""
    return f"[{t}] {text}" if t else text


def _dump_body(body: str) -> str | None:
    import tempfile
    try:
        fd, path = tempfile.mkstemp(prefix="ehuvpn-respuesta-", suffix=".html")
        with os.fdopen(fd, "w") as f:
            f.write(body)
        return path
    except OSError:
        return None
