"""
Fase 5: rutas y DNS en macOS, con restauración garantizada.

Túnel completo, en este orden (al salir, al revés):

 1. Leer la ruta por defecto ORIGINAL (route -n get default): p. ej. 192.168.1.1 en en0.
 2. Ruta de host al gateway VPN por esa ruta original:
        route add -host 158.227.0.15 192.168.1.1
    Sin ella, los propios paquetes TLS del túnel entrarían en el túnel (bucle).
 3. "Ruta por defecto" por la utun con dos medias rutas:
        route add -net 0.0.0.0/1   -interface utunN
        route add -net 128.0.0.0/1 -interface utunN
    Son más específicas que 0/0, así que ganan sin borrar la ruta por defecto
    original: restaurar es trivial (y el kernel las borra al cerrar la utun).
 4. DNS: macOS no usa /etc/resolv.conf para resolver; lo decide configd a
    partir del "dynamic store". Publicamos un servicio propio ligado a la utun:
        State:/Network/Service/fortivpn/IPv4  (InterfaceName utunN, OverridePrimary 1)
        State:/Network/Service/fortivpn/DNS   (ServerAddresses ...)
    (Probado y descartado: modificar el DNS del servicio de en0, como hace
    vpnc-script; mDNSResponder enviaba las consultas por en0.)

Cada paso se apunta en un fichero de estado (/var/run/fortivpn.json) ANTES de
seguir, para que `--down` pueda deshacerlo aunque el proceso muera con kill -9.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import time
import sys
from dataclasses import asdict, dataclass, field
from typing import Callable

STATE_FILE = "/var/run/fortivpn.json"
DNS_BACKUP_KEY = "State:/Network/fortivpn/DNS-backup"   # versión anterior
OWN_SERVICE = "State:/Network/Service/fortivpn"
HALF_DEFAULTS = ("0.0.0.0/1", "128.0.0.0/1")

Runner = Callable[..., str]


def sh(args: list[str], input: str | None = None, check: bool = True) -> str:
    """Ejecuta una orden capturando su salida (route es muy hablador)."""
    r = subprocess.run(args, input=input, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise subprocess.CalledProcessError(r.returncode, args, r.stdout, r.stderr)
    return r.stdout


# --------------------------------------------------------------------------
# Parseo de salidas de órdenes
# --------------------------------------------------------------------------

def parse_kv(out: str) -> dict[str, str]:
    """Líneas 'clave: valor' (route get) o 'Clave : valor' (scutil show)."""
    d = {}
    for line in out.splitlines():
        k, sep, v = line.strip().partition(":")
        if sep and v.strip() and not v.strip().startswith("<"):
            d.setdefault(k.strip(), v.strip())
    return d


def scutil_has_key(out: str) -> bool:
    return "No such key" not in out


# --------------------------------------------------------------------------
# Rutas sueltas (también usado en modo split)
# --------------------------------------------------------------------------

def add_route_via_interface(dest: str, ifname: str, gateway_ip: str | None = None,
                            run: Runner = sh) -> str:
    """Encamina `dest` (IP o CIDR) por `ifname`. Devuelve la red normalizada.

    Se niega a encaminar por el túnel la IP del propio servidor VPN.
    """
    net = ipaddress.ip_network(dest, strict=False)
    if gateway_ip and ipaddress.ip_address(gateway_ip) in net:
        raise ValueError(f"{net} contiene el gateway VPN {gateway_ip}: crearía un bucle")
    kind = "-host" if net.prefixlen == net.max_prefixlen else "-net"
    target = str(net.network_address) if kind == "-host" else str(net)
    run(["route", "-n", "add", kind, target, "-interface", ifname])
    return str(net)


# --------------------------------------------------------------------------
# Configuración completa + restauración
# --------------------------------------------------------------------------

@dataclass
class SavedState:
    pid: int
    ifname: str
    vpn_gateway: str
    orig_gateway: str | None = None
    orig_interface: str | None = None
    host_route: bool = False
    half_defaults: bool = False
    dns_service: str | None = None
    dns_existed: bool = False
    dns_set: bool = False
    own_service: bool = False           # DNS en nuestro servicio State:/Network/Service/fortivpn
    local_ip: str | None = None         # para `--status` (el fichero es legible sin sudo)
    dns: list[str] = field(default_factory=list)
    started: float = 0.0                # time.time() al subir
    status: str = "conectada"           # o "reconectando" (lo lee el icono de la barra)
    warnings: list[str] = field(default_factory=list)


class NetSetup:
    def __init__(self, run: Runner = sh, state_file: str = STATE_FILE,
                 log: Callable[[str], None] = print) -> None:
        self.run, self.state_file, self.log = run, state_file, log
        self.state: SavedState | None = None     # lo aplicado hasta ahora

    # -- fichero de estado --------------------------------------------------
    def save(self, st: SavedState) -> None:
        tmp = self.state_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.fchmod(fd, 0o644)                  # por si quedó un .tmp viejo con otros permisos
        with os.fdopen(fd, "w") as f:          # sin secretos: legible para `--status`
            json.dump(asdict(st), f)
        os.replace(tmp, self.state_file)      # atómico: nunca queda a medias

    def load(self) -> SavedState | None:
        try:
            with open(self.state_file) as f:
                return SavedState(**json.load(f))
        except FileNotFoundError:
            return None

    # -- subir ----------------------------------------------------------------
    def apply(self, ifname: str, vpn_gateway: str, dns: list[str],
              split_routes: list[str] | None = None,
              search_domains: list[str] = (), local_ip: str | None = None,
              peer_ip: str | None = None) -> SavedState:
        """split_routes=None -> túnel completo. local_ip/peer_ip: los de IPCP."""
        st = self.state = SavedState(os.getpid(), ifname, vpn_gateway, local_ip=local_ip,
                                     dns=list(dns), started=time.time())
        self.save(st)

        # 1. ruta por defecto original
        d = parse_kv(self.run(["route", "-n", "get", "default"]))
        st.orig_gateway, st.orig_interface = d.get("gateway"), d.get("interface")
        if not (st.orig_gateway or st.orig_interface):
            raise RuntimeError("no se encuentra la ruta por defecto original")
        self.save(st)

        if split_routes is None:
            # 2. ruta de host al gateway VPN por el camino original
            self.run(["route", "-n", "delete", "-host", vpn_gateway], check=False)  # resto viejo
            via = [st.orig_gateway] if st.orig_gateway else ["-interface", st.orig_interface]
            self.run(["route", "-n", "add", "-host", vpn_gateway, *via])
            st.host_route = True
            self.save(st)
            self.log(f"  ruta {vpn_gateway}/32 -> {' '.join(via)} (camino original)")
            # 3. medias rutas por defecto por la utun
            st.half_defaults = True
            self.save(st)                      # antes: si falla a medias, se borran igual
            for net in HALF_DEFAULTS:
                self.run(["route", "-n", "add", "-net", net, "-interface", ifname])
            self.log(f"  rutas 0.0.0.0/1 y 128.0.0.0/1 -> {ifname} (todo el tráfico IPv4)")
        else:
            for dest in [*split_routes, *dns]:
                net = add_route_via_interface(dest, ifname, vpn_gateway, self.run)
                self.log(f"  ruta {net} -> {ifname}")

        # 4. DNS
        if dns:
            self._set_dns(st, dns, search_domains, local_ip, peer_ip,
                          full=split_routes is None)
        return st

    def _set_dns(self, st: SavedState, dns: list[str], search: list[str],
                 local_ip: str | None, peer_ip: str | None, full: bool) -> None:
        """Publica un servicio de red PROPIO ligado a la utun.

        Lección aprendida: poner los DNS de la VPN en el servicio de en0 no
        funciona en macOS moderno: mDNSResponder ata cada servidor DNS a la
        interfaz de su servicio (IP_BOUND_IF), así que las consultas a
        10.10.13.107 salían por en0 y no por la utun (getaddrinfo -> timeout).

        Con un servicio propio cuyo InterfaceName es la utun:
          - túnel completo: OverridePrimary=1 lo convierte en el servicio
            primario -> su DNS es el resolutor por defecto del sistema;
          - split: SupplementalMatchDomains -> solo esos dominios van a la VPN.
        Restaurar = borrar nuestras dos claves; no se toca nada del usuario.
        """
        st.dns_set = st.own_service = True
        self.save(st)                          # antes de tocar: --down sabrá deshacerlo
        script = ["open", "d.init", f"d.add InterfaceName {st.ifname}"]
        if local_ip:
            script.append(f"d.add Addresses * {local_ip}")
        if peer_ip:
            script.append(f"d.add DestAddresses * {peer_ip}")
        if full:
            if peer_ip:
                script.append(f"d.add Router {peer_ip}")
            script.append("d.add OverridePrimary # 1")
        script += [f"set {OWN_SERVICE}/IPv4",
                   "d.init", f"d.add ServerAddresses * {' '.join(dns)}"]
        if search:
            script.append(f"d.add SearchDomains * {' '.join(search)}")
        if not full:
            match = list(search) or ["ehu.eus"]
            script.append(f"d.add SupplementalMatchDomains * {' '.join(match)}")
        script += [f"set {OWN_SERVICE}/DNS", "quit", ""]
        self.run(["scutil"], input="\n".join(script))
        self._flush_dns()
        how = "resolutor principal" if full else "solo dominios " + ", ".join(search or ["ehu.eus"])
        self.log(f"  DNS {', '.join(dns)} en {OWN_SERVICE} ({st.ifname}, {how})")

    def _flush_dns(self) -> None:
        self.run(["dscacheutil", "-flushcache"], check=False)
        self.run(["killall", "-HUP", "mDNSResponder"], check=False)

    # -- bajar ------------------------------------------------------------------
    def restore(self, st: SavedState | None = None) -> list[str]:
        """Deshace todo lo apuntado en `st` (por defecto, lo aplicado por este
        objeto, aunque apply() se interrumpiera a medias). Sigue aunque falle
        algún paso."""
        st = st or self.state
        if st is None:
            return []
        self.state = None
        errors = []

        def step(desc, fn):
            try:
                fn()
            except Exception as e:             # noqa: BLE001 - restaurar lo máximo posible
                errors.append(f"{desc}: {e}")

        if st.dns_set and st.own_service:
            script = f"open\nremove {OWN_SERVICE}/DNS\nremove {OWN_SERVICE}/IPv4\nquit\n"
            step("DNS", lambda: self.run(["scutil"], input=script))
            step("caché DNS", self._flush_dns)
            self.log("  servicio DNS de la VPN eliminado (vuelve el DNS original)")
        elif st.dns_set and st.dns_service:      # estado de la versión anterior
            key = f"State:/Network/Service/{st.dns_service}/DNS"
            if st.dns_existed:
                script = f"open\nget {DNS_BACKUP_KEY}\nset {key}\nremove {DNS_BACKUP_KEY}\nquit\n"
            else:
                script = f"open\nremove {key}\nquit\n"
            step("DNS", lambda: self.run(["scutil"], input=script))
            step("caché DNS", self._flush_dns)
            self.log("  DNS original restaurado")
        if st.half_defaults:
            for net in HALF_DEFAULTS:          # puede que ya no existan (utun cerrada)
                self.run(["route", "-n", "delete", "-net", net], check=False)
        if st.host_route:
            step("ruta al gateway",
                 lambda: self.run(["route", "-n", "delete", "-host", st.vpn_gateway]))
            self.log(f"  ruta {st.vpn_gateway}/32 eliminada")
        try:
            os.unlink(self.state_file)
        except FileNotFoundError:
            pass
        for e in errors:
            print(f"  ERROR restaurando {e}", file=sys.stderr)
        return errors


def fortivpn_running(pid: int) -> bool:
    """¿Sigue vivo ESE pid y es un fortivpn? (tras un kill -9 el pid se reutiliza)."""
    r = subprocess.run(["ps", "-p", str(pid), "-o", "command="],
                       capture_output=True, text=True)
    return r.returncode == 0 and ("fortivpn" in r.stdout or "ehuvpn" in r.stdout)
