"""
Uso:  python3 -m fortivpn [--host vpn2.ehu.eus] [-v] [--show-xml]
                          [--cookie FICHERO] [--keep-cookie FICHERO]
                          [--sniff SEG [--passive] | --ppp SEG | --up [--route CIDR]...]

Fase 1: autenticación, configuración del túnel y logout.
Fase 2: --sniff SEG abre el túnel, envía UN LCP Conf-Req (salvo --passive) y
        muestra lo que llega durante SEG segundos sin contestar.
Fase 3: --ppp SEG negocia LCP + IPCP hasta OPENED, contesta a los Echo del
        servidor durante SEG segundos y cierra con LCP Term-Req.
Fase 4: --up (con sudo) crea una utun, la configura con la IP de IPCP, encamina
        por ella los DNS del XML y las redes --route, y reenvía IPv4 hasta Ctrl+C.

--cookie FICHERO      reutiliza una SVPNCOOKIE guardada (no pide contraseña ni OTP)
--keep-cookie FICHERO guarda la cookie (0600) y NO hace logout al terminar
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import http.client
import os
import signal
import subprocess
import sys
import threading
import time

from . import keychain
from . import ppp
from . import selftest as selftest_mod
from . import totp as totp_mod
from .auth import AuthError, FortiSession
from .routes_dns import STATE_FILE, NetSetup, fortivpn_running

LOG_FILE = "/var/log/ehuvpn.log"
from .tunnel import CookieRejected, Tunnel, TunnelError, open_tunnel
from .vpn import Link


def _hexdump(data: bytes, indent: str = "      ") -> str:
    return "\n".join(f"{indent}{i:04x}  {data[i:i + 16].hex(' ')}"
                     for i in range(0, len(data), 16))


def auto_otp(gen: "totp_mod.TOTP"):
    """Responde al desafío 2FA con el TOTP calculado a partir del llavero."""
    def answer(ch):
        code = gen.now()
        print(f"Servidor: {ch.message or 'código 2FA'}\nOTP: {code[:2]}{'*' * (len(code) - 2)}"
              "  (generado desde el llavero)")
        return code
    return answer


def ask_otp(ch):
    start = time.monotonic()
    extra = f" (tienes {ch.timeout} s)" if ch.timeout else ""
    print(f"Servidor: {ch.message or 'código 2FA'}{extra}")
    code = input("OTP: ")
    if ch.timeout and time.monotonic() - start > ch.timeout:
        print("Aviso: se ha superado el tiempo del desafío", file=sys.stderr)
    return code


class FrameLog:
    """Imprime cada trama con su instante relativo y sentido (> sale, < entra)."""

    def __init__(self, verbose: bool) -> None:
        self.t0 = time.monotonic()
        self.verbose = verbose

    def __call__(self, arrow: str, proto: int, payload: bytes) -> None:
        if (not self.verbose and proto == ppp.PROTO_LCP and len(payload) > 0
                and payload[0] in (ppp.ECHO_REQ, ppp.ECHO_REP)):
            return                       # DPD: un Echo cada 10 s de silencio; solo con -v
        print(f"  [{time.monotonic() - self.t0:7.3f}s] {arrow} {ppp.describe(proto, payload)}")
        if self.verbose:
            print(_hexdump(proto.to_bytes(2, "big") + payload))


def _open(s: FortiSession) -> Tunnel:
    sock = open_tunnel(s.host, s.port, s.svpncookie)
    print(f"  TLS {sock.version()}  {sock.cipher()[0]}  "
          f"local {sock.getsockname()[0]}:{sock.getsockname()[1]}")
    return Tunnel(sock)


def sniff(s: FortiSession, seconds: int, verbose: bool, passive: bool) -> None:
    print(f"\nAbriendo túnel (socket TLS propio) y escuchando {seconds} s...")
    tun = _open(s)
    log = FrameLog(verbose)
    n = 0
    try:
        if not passive:
            # El FortiGate no habla primero: UN Conf-Req y ya no contestamos nada.
            pkt = ppp.lcp_conf_req(1, os.urandom(4))
            tun.send(ppp.PROTO_LCP, pkt)
            log(">", ppp.PROTO_LCP, pkt)
        end = log.t0 + seconds
        while (left := end - time.monotonic()) > 0:
            for proto, payload in tun.recv_frames(min(left, 1.0)):
                n += 1
                log("<", proto, payload)
        print(f"Fin de la escucha: {n} tramas.")
    except TunnelError as e:
        print(f"  {e}  ({n} tramas recibidas)")
    finally:
        tun.close()


@contextlib.contextmanager
def signals_ignored():
    """Durante la limpieza, un segundo Ctrl+C no debe dejarla a medias."""
    sigs = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    old = {sg: signal.signal(sg, signal.SIG_IGN) for sg in sigs}
    try:
        yield
    finally:
        for sg, h in old.items():
            signal.signal(sg, h)


def notify(msg: str) -> None:
    """Notificación de macOS en la sesión del usuario real (somos root vía sudo)."""
    script = f'display notification "{msg}" with title "ehuvpn"'
    try:
        subprocess.run(keychain._as_user(["osascript", "-e", script]),
                       capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        pass


PKG_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def start_menubar() -> None:
    """Icono en la barra de menús (app Swift menubar/EhuVpnMenu.swift), como el
    usuario real. Se cierra sola cuando la VPN termina (vigila el fichero de estado)."""
    uid, user = os.environ.get("SUDO_UID"), os.environ.get("SUDO_USER")
    binary = next((b for b in (os.path.join(PKG_PARENT, "EhuVpnMenu"),            # copia instalada
                               os.path.join(PKG_PARENT, "build", "EhuVpnMenu"))   # proyecto
                   if os.access(b, os.X_OK)), None)
    if not (binary and uid and user) or user == "root":
        return
    root_py = os.path.join(PKG_PARENT, "ehuvpn-root.py")
    if os.path.exists(root_py):          # copia de root: coincide con la regla de sudoers
        down = ["/usr/bin/python3", "-I", root_py, "--down"]
    else:
        down = [sys.executable, "-c", f"import sys; sys.path.insert(0, {PKG_PARENT!r}); "
                "from fortivpn.cli import main; sys.exit(main())", "--down"]
    try:
        subprocess.Popen(["launchctl", "asuser", uid, "sudo", "-u", user, binary, *down],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        print(f"  (sin icono en la barra de menús: {e})")


def daemonize(net: NetSetup | None) -> None:
    """Pasa la VPN ya establecida a segundo plano y devuelve la terminal.

    El padre espera a que el hijo esté listo (pipe) y sale con os._exit: sin
    ejecutar ningún finally (nada de restaurar red ni cerrar la utun; el hijo
    conserva los mismos descriptores). El hijo crea sesión nueva (setsid) para
    que cerrar la terminal no le mande SIGHUP, y escribe en LOG_FILE.
    """
    sys.stdout.flush()
    sys.stderr.flush()
    r, w = os.pipe()
    pid = os.fork()
    if pid > 0:                                   # padre
        os.close(w)
        os.read(r, 1)                             # EOF cuando el hijo está listo
        print(f"  *** VPN en segundo plano (pid {pid}). Log: {LOG_FILE}\n"
              f"      ehuvpn status | ehuvpn log | ehuvpn down", flush=True)
        os._exit(0)
    os.close(r)
    os.setsid()
    log = os.open(LOG_FILE, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(log, 1)
    os.dup2(log, 2)
    os.close(null)
    os.close(log)
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
    print(f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} fortivpn en segundo plano "
          f"(pid {os.getpid()}) =====")
    if net is not None and net.state is not None:
        net.state.pid = os.getpid()               # `--down` y `--status` buscan este pid
        net.save(net.state)
    os.close(w)                                   # el padre ya puede salir


def run_link(s: FortiSession, cfg, seconds: int | None, verbose: bool,
             utun=None, net: NetSetup | None = None,
             split_routes: list[str] | None = None, search: list[str] = (),
             trace_ip: bool = False, selftest: bool = False,
             background: bool = False) -> bool:
    """Fase 3 (sin utun), 4-6 (con utun + rutas/DNS + DPD/reconexión)."""
    print("\nAbriendo túnel y negociando PPP" +
          (f" (mantener {seconds} s)..." if seconds else " (Ctrl+C para salir)..."))
    tun = _open(s)
    gateway_ip = tun.sock.getpeername()[0]
    s.pin_to(gateway_ip)                 # HTTP (reconexión, logout) por IP: sin depender del DNS
    log = FrameLog(verbose)
    sess = ppp.PPPSession(cfg.assigned_ipv4)

    def established(link: Link) -> None:
        lcp, ipcp = link.sess.lcp, link.sess.ipcp
        print(f"  *** PPP OPENED en {time.monotonic() - log.t0:.3f} s: "
              f"IP local {ipcp.local_ip}, IP servidor {ipcp.peer_ip}, "
              f"MRU nuestro {lcp.mru} / del servidor {lcp.peer_mru}")
        if lcp.rejected_protocols:
            print(f"      protocolos rechazados por el servidor: "
                  f"{[hex(p) for p in lcp.rejected_protocols]}")
        if utun is None:
            return
        mtu = min(lcp.mru or 1500, lcp.peer_mru)
        utun.configure(ipcp.local_ip, ipcp.peer_ip, mtu)
        print(f"  {utun.name}: {ipcp.local_ip} -> {ipcp.peer_ip}  mtu {mtu}")
        net.apply(utun.name, gateway_ip, cfg.dns, split_routes, search,
                  local_ip=ipcp.local_ip, peer_ip=ipcp.peer_ip)
        if selftest:
            def worker():
                time.sleep(1)                    # que mDNSResponder recoja el DNS nuevo
                try:
                    selftest_mod.run_all(cfg.dns, lambda m: print(m, flush=True))
                finally:
                    link.stop = True             # el bucle principal cierra y restaura
            threading.Thread(target=worker, daemon=True).start()
            print("  *** VPN activa: ejecutando autodiagnóstico (se apaga sola al terminar)...")
        elif background:
            daemonize(net)
            notify(f"VPN conectada ({ipcp.local_ip})")
            start_menubar()
        else:
            start_menubar()
            print(f"  *** VPN activa (pid {os.getpid()}). Ctrl+C o "
                  "ehuvpn down / sudo python3 -m fortivpn --down para salir.")
            print(f"      Pruebas: sudo kill -USR1 {os.getpid()}  (corta el TLS -> reconexión)"
                  f"   sudo kill -USR2 {os.getpid()}  (agujero negro -> DPD)")

    def set_status(status: str) -> None:
        if net is not None and net.state is not None:
            net.state.status = status            # lo muestra el icono de la barra
            net.save(net.state)

    def lost(link: Link) -> None:
        set_status("reconectando")

    def reconnected(link: Link, old_ip: str) -> None:
        set_status("conectada")
        ipcp = link.sess.ipcp
        if ipcp.local_ip != old_ip:          # raro: el FortiGate suele repetir IP
            mtu = min(link.sess.lcp.mru or 1500, link.sess.lcp.peer_mru)
            utun.configure(ipcp.local_ip, ipcp.peer_ip, mtu)
            print(f"  AVISO: IP nueva {ipcp.local_ip}; las conexiones abiertas se perderán")

    def opener() -> Tunnel:
        # Por IP: el DNS del sistema apunta ahora a la VPN caída. La ruta de
        # host al gateway sigue por el router original.
        # Observado en vpn2.ehu.eus: con solo la cookie, el servidor acepta TLS
        # y cierra al pedir el túnel. Como openfortivpn, hay que volver a pedir
        # la "asignación" (/remote/fortisslvpn + _xml) antes de cada túnel.
        try:
            s.request_allocation()
            s.get_config()
        except AuthError as e:
            raise CookieRejected(f"la sesión ya no es válida ({e})") from e
        except http.client.HTTPException as e:
            raise TunnelError(f"HTTP: {e!r}") from e
        sock = open_tunnel(s.host, s.port, s.svpncookie, timeout=10, connect_ip=gateway_ip)
        print(f"  ... TLS reabierto: {sock.version()}  local "
              f"{sock.getsockname()[0]}:{sock.getsockname()[1]}")
        return Tunnel(sock)

    def ip_line(msg: str) -> None:
        print(f"  [{time.monotonic() - log.t0:7.3f}s]   {msg}")

    link = Link(tun, sess, utun, log, established, ip_line if trace_ip else None,
                opener=opener if utun is not None else None,
                on_reconnected=reconnected, on_lost=lost,
                reconnect_window=cfg.reconnect_window or 255)

    def toggle_blackhole(*_):
        link.blackhole = not link.blackhole
        print(f"  [SIGUSR2] agujero negro {'ACTIVADO: se descarta todo lo recibido' if link.blackhole else 'desactivado'}",
              flush=True)

    def force_drop(*_):
        link.force_drop = True
    signal.signal(signal.SIGUSR1, force_drop)
    signal.signal(signal.SIGUSR2, toggle_blackhole)
    # Ctrl+T en la terminal (SIGINFO, propio de BSD/macOS): estado sin parar la VPN
    signal.signal(signal.SIGINFO, lambda *_: print(
        f"  [{time.monotonic() - log.t0:7.1f}s] {'OPENED' if link.up else 'negociando'}; "
        f"{link.stats}; reconexiones {link.reconnects}", flush=True))
    try:
        link.start()
        link.run(seconds)
        if not link.up:
            print(f"  No se llegó a OPENED (LCP {_state(link.sess.lcp)}, "
                  f"IPCP {_state(link.sess.ipcp)}).")
    except (TunnelError, ppp.PPPError) as e:
        print(f"  {e}")
    except (subprocess.CalledProcessError, RuntimeError, ValueError) as e:
        detail = getattr(e, "stderr", "") or ""
        print(f"  Error configurando la red: {e} {detail.strip()}")
    except KeyboardInterrupt:
        print("\n  Ctrl+C / SIGTERM: cerrando...")
    finally:
        with signals_ignored():
            try:
                link.shutdown()                  # Term-Req -> Term-Ack (máx. 3 s)
            except (OSError, ValueError, TunnelError):
                pass                             # túnel ya muerto: nada que cerrar
            link.tunnel.close()
            if net is not None:
                net.restore()                    # DNS y rutas como estaban
        print(f"  Tráfico: {link.stats}; reconexiones: {link.reconnects}")
        if background and link.connected_once:
            notify("VPN desconectada")
    return link.up


def _state(cp: ppp.ControlProtocol) -> str:
    return f"ack_enviado={cp.ack_sent} ack_recibido={cp.ack_rcvd}"


def main() -> int:
    ap = argparse.ArgumentParser(prog="fortivpn")
    ap.add_argument("--host", default="vpn2.ehu.eus")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("-u", "--user")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--show-xml", action="store_true")
    ap.add_argument("--cookie", metavar="FICHERO")
    ap.add_argument("--keep-cookie", metavar="FICHERO")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--sniff", type=int, metavar="SEG", default=0)
    mode.add_argument("--ppp", type=int, metavar="SEG", default=0)
    mode.add_argument("--up", action="store_true",
                      help="VPN completa: utun, rutas y DNS hasta Ctrl+C (requiere sudo)")
    mode.add_argument("--selftest", action="store_true",
                      help="como --up, pero ejecuta pruebas de conectividad y se apaga sola (sudo)")
    mode.add_argument("--down", action="store_true",
                      help="parar la VPN activa, o restaurar red tras un cierre brusco (sudo)")
    mode.add_argument("--status", action="store_true",
                      help="estado de la VPN (sin sudo)")
    mode.add_argument("--save-password", action="store_true",
                      help="guardar usuario y contraseña en el llavero de macOS (sin sudo)")
    mode.add_argument("--forget-password", action="store_true",
                      help="borrar la contraseña (y la semilla OTP) guardadas en el llavero")
    mode.add_argument("--check-password", action="store_true",
                      help="comparar (en local, sin el servidor) una contraseña con la del llavero")
    mode.add_argument("--save-otp", action="store_true",
                      help="guardar la semilla TOTP (otpauth://... o base32) en el llavero")
    mode.add_argument("--import-csv", metavar="FICHERO",
                      help="importar usuario, contraseña y OTP de loginsso.ehu.es desde "
                           "el CSV de «Exportar contraseñas»")
    ap.add_argument("--ask-otp", action="store_true",
                    help="pedir el OTP a mano aunque haya semilla en el llavero")
    ap.add_argument("-b", "--background", action="store_true",
                    help="con --up: tras conectar, seguir en segundo plano y devolver la terminal")
    ap.add_argument("--no-keychain", action="store_true",
                    help="no leer la contraseña del llavero; pedirla siempre")
    ap.add_argument("--passive", action="store_true",
                    help="con --sniff, no enviar el LCP Conf-Req inicial")
    ap.add_argument("--route", action="append", default=[], metavar="CIDR",
                    help="con --up: modo split, encaminar SOLO estas redes (y los DNS) por el túnel")
    ap.add_argument("--search-domain", action="append", default=[], metavar="DOMINIO",
                    help="con --up: dominio de búsqueda DNS (p. ej. ehu.eus)")
    ap.add_argument("--trace-ip", action="store_true",
                    help="con --up/--ppp: una línea por paquete IP (> sale, < entra)")
    a = ap.parse_args()
    if a.selftest:
        a.up = True                      # mismo camino que --up, con pruebas y autoapagado

    if a.status:
        return cmd_status()
    if a.save_password or a.forget_password or a.save_otp or a.import_csv or a.check_password:
        return cmd_keychain(a)
    if (a.up or a.down) and os.geteuid() != 0:
        print("--up/--down tocan interfaces, rutas y DNS: hace falta sudo "
              "(sudo python3 -m fortivpn --up)", file=sys.stderr)
        return 1
    if a.down:
        return cmd_down()

    utun = net = None
    if a.up:
        net = NetSetup()
        old = net.load()
        if old is not None:
            if fortivpn_running(old.pid):
                print(f"Ya hay una VPN activa (pid {old.pid}). Usa --down antes.", file=sys.stderr)
                return 1
            print(f"Restos de una ejecución anterior (pid {old.pid}) en {STATE_FILE}: restaurando...")
            net.restore(old)
        # SIGTERM (kill, --down, apagado) y SIGHUP (cerrar la terminal) -> cierre ordenado
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        signal.signal(signal.SIGHUP, signal.default_int_handler)
        from .tun_macos import Utun
        utun = Utun()                    # se crea ya (falla pronto), se configura tras IPCP
        print(f"Interfaz {utun.name} creada (sin configurar hasta que PPP esté OPENED).")

    s = FortiSession(a.host, a.port, verbose=a.verbose)
    try:
        if a.cookie:
            with open(os.path.expanduser(a.cookie)) as f:
                s.cookies["SVPNCOOKIE"] = f.read().strip()
            print(f"Usando SVPNCOOKIE de {a.cookie}.")
        else:
            found = None if a.no_keychain else keychain.lookup(a.host, a.user)
            if found:
                user, password = found
                print(f"Usuario {user}: contraseña tomada del llavero de macOS.")
            else:
                user = a.user or input("Usuario LDAP: ").strip()
                password = getpass.getpass("Contraseña: ")
            otp_cb = ask_otp
            seed = None if (a.no_keychain or a.ask_otp) else keychain.lookup_otp(a.host, user)
            if seed:
                try:
                    otp_cb = auto_otp(totp_mod.parse(seed))
                except ValueError as e:
                    print(f"Aviso: semilla OTP del llavero no válida ({e}); pídelo a mano.",
                          file=sys.stderr)
            try:
                s.login(user, password, otp_cb)
            except AuthError as e:
                if found and "credenciales incorrectas" in str(e):
                    print("Pista: la contraseña venía del llavero; compruébala sin gastar "
                          "intentos con `ehuvpn comprobar-clave` (o usa --no-keychain).",
                          file=sys.stderr)
                raise
            print(f"Autenticado. SVPNCOOKIE recibida ({len(s.svpncookie)} caracteres).")

        if a.sniff or a.ppp or a.up:
            s.request_allocation()
        cfg, xml = s.get_config()
        print(f"  IP asignada : {cfg.assigned_ipv4}")
        print(f"  DNS         : {', '.join(cfg.dns)}")
        print(f"  Túnel       : {'completo' if cfg.full_tunnel else cfg.routes}")
        print(f"  Métodos     : {', '.join(cfg.tunnel_methods)}  DTLS={cfg.dtls}")
        print(f"  Inactividad : {cfg.idle_timeout} s   Sesión máx.: {cfg.auth_timeout} s")
        print(f"  Reconexión  : {cfg.reconnect_window} s (misma IP: {cfg.check_src_ip})")
        if a.show_xml:
            print(xml)

        if a.sniff:
            sniff(s, a.sniff, a.verbose, a.passive)
        elif a.ppp:
            run_link(s, cfg, a.ppp, a.verbose)
        elif a.up:
            if a.route:
                split = a.route
            elif cfg.full_tunnel:
                split = None
            else:
                split = [f"{ip}/{mask}" for ip, mask in cfg.routes]
            run_link(s, cfg, 120 if a.selftest else None, a.verbose, utun, net, split,
                     a.search_domain, a.trace_ip, a.selftest,
                     background=a.background and not a.selftest)

        if a.keep_cookie:
            path = os.path.expanduser(a.keep_cookie)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(s.svpncookie + "\n")
            print(f"Cookie guardada en {a.keep_cookie}; sesión NO cerrada.")
        else:
            s.logout()
            print("Sesión cerrada (logout).")
        return 0
    except AuthError as e:
        print(f"Error de autenticación: {e}", file=sys.stderr)
        return 1
    except (OSError, http.client.HTTPException) as e:
        print(f"Error de red: {e!r}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrumpido.", file=sys.stderr)
        return 130
    finally:
        s.close()
        if net is not None:
            net.restore()                # por si se interrumpió fuera de run_link
        if utun is not None:
            utun.close()                 # el kernel borra la interfaz y sus rutas
            print(f"Interfaz {utun.name} eliminada.")


def cmd_down() -> int:
    net = NetSetup()
    st = net.load()
    if st is None:
        print(f"No hay VPN activa (no existe {STATE_FILE}).")
        return 0
    if fortivpn_running(st.pid):
        print(f"Parando la VPN (pid {st.pid}) con SIGTERM...")
        os.kill(st.pid, signal.SIGTERM)
        end = time.monotonic() + 15
        while time.monotonic() < end:
            if net.load() is None:
                print("VPN parada; red restaurada.")
                return 0
            time.sleep(0.2)
        print("El proceso no ha terminado en 15 s; restauro la red a mano.")
    else:
        print(f"El proceso {st.pid} ya no existe (¿kill -9?); restaurando la red...")
    return 1 if net.restore(st) else 0


def _ago(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, sec = divmod(rem, 60)
    return f"{h} h {m:02d} min" if h else f"{m} min {sec:02d} s"


def cmd_status() -> int:
    st = NetSetup().load()
    if st is None:
        print("VPN desconectada.")
        return 1
    if not fortivpn_running(st.pid):
        print(f"VPN caída: el proceso {st.pid} ya no existe pero la red sigue tocada.\n"
              "  Arréglalo con: ehuvpn down")
        return 2
    mode = "túnel completo" if st.half_defaults else "split"
    since = f", activa desde hace {_ago(time.time() - st.started)}" if st.started else ""
    print(f"VPN conectada (pid {st.pid}{since})")
    print(f"  interfaz {st.ifname}  IP {st.local_ip or '?'}  gateway {st.vpn_gateway}  ({mode})")
    if st.dns:
        print(f"  DNS {', '.join(st.dns)}")
    for w in st.warnings:
        print(f"  aviso: {w}")
    return 0


def cmd_keychain(a) -> int:
    if os.geteuid() == 0:
        print("Hazlo sin sudo: el llavero es de tu usuario.", file=sys.stderr)
        return 1
    if a.forget_password:
        ok = keychain.delete(a.host)
        print("Contraseña borrada del llavero." if ok else "No había contraseña guardada.")
        if keychain.delete(a.host, keychain.otp_service_name(a.host)):
            print("Semilla OTP borrada del llavero.")
        return 0
    if a.check_password:
        import hmac
        found = keychain.lookup(a.host, a.user)
        if not found:
            print("No hay contraseña guardada en el llavero.")
            return 1
        typed = getpass.getpass(f"Contraseña de la VPN para {found[0]} (no se ve): ")
        if hmac.compare_digest(typed.encode(), found[1].encode()):
            print("Coincide con la del llavero.")
            return 0
        print(f"NO coincide: la del llavero tiene {len(found[1])} caracteres y la escrita "
              f"{len(typed)}. Corrígela con: ehuvpn guardar-clave -u {found[0]}")
        return 1
    if a.import_csv:
        return cmd_import_csv(a.host, os.path.expanduser(a.import_csv))
    if a.save_otp:
        found = keychain.lookup(a.host, a.user)
        user = a.user or (found[0] if found else input("Usuario LDAP: ").strip())
        seed = getpass.getpass("Pega el URI otpauth://... o la semilla base32 (no se ve): ")
        return _store_otp(a.host, user, seed)
    user = a.user or input("Usuario LDAP: ").strip()
    if not user:
        return 1
    print(f"Guardando en el llavero «inicio de sesión» como «{keychain.service_name(a.host)}».\n"
          "Escribe la contraseña de la VPN (security la pide dos veces; no se ve al escribir):")
    if not keychain.save_interactive(a.host, user):
        print("No se pudo guardar.", file=sys.stderr)
        return 1
    print("Guardada. A partir de ahora `ehuvpn up` solo pedirá el OTP.")
    return 0


def _store_otp(host: str, user: str, seed: str) -> int:
    try:
        gen = totp_mod.parse(seed)
    except (ValueError, TypeError) as e:          # binascii.Error hereda de ValueError
        print(f"Semilla no válida: {e}", file=sys.stderr)
        return 1
    ok = keychain.store(keychain.otp_service_name(host), user, seed.strip(), f"ehuvpn OTP ({host})")
    if not ok or keychain.lookup_otp(host, user) != seed.strip():
        print("No se pudo guardar la semilla en el llavero.", file=sys.stderr)
        return 1
    t = time.time()
    print(f"Semilla OTP guardada. Código actual: {gen.at(t)} "
          f"(quedan {gen.remaining(t):.0f} s): compáralo con la app Contraseñas.")
    return 0


def cmd_import_csv(host: str, path: str) -> int:
    try:
        user, password, otp = keychain.find_in_export(path)
    except (OSError, LookupError, UnicodeDecodeError) as e:
        print(f"No se pudo leer {path}: {e}", file=sys.stderr)
        return 1
    print(f"Entrada de loginsso.ehu encontrada: usuario {user}"
          f"{', con código OTP' if otp else ', SIN código OTP'}.")
    if not keychain.store(keychain.service_name(host), user, password, f"ehuvpn ({host})") \
            or keychain.lookup(host, user) != (user, password):
        print("No se pudo guardar la contraseña en el llavero.", file=sys.stderr)
        return 1
    print("Contraseña guardada en el llavero.")
    rc = _store_otp(host, user, otp) if otp else 0
    print(f"\nOJO: {path} tiene TODAS tus contraseñas en claro.")
    if input("¿Lo borro ahora? [S/n] ").strip().lower() in ("", "s", "si", "sí", "y"):
        os.remove(path)
        print("Borrado.")
    else:
        print("Bórralo tú cuanto antes (y vacía la papelera si lo mueves allí).")
    return rc
