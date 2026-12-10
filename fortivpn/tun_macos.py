"""
Fase 4: interfaz de túnel utun en macOS (requiere root).

macOS no tiene /dev/tun: las interfaces utunN se crean abriendo un socket de
"control del kernel" y conectándolo al control com.apple.net.utun_control:

    s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
    ioctl(s, CTLIOCGINFO, {ctl_id=0, ctl_name="com.apple.net.utun_control"})
        -> el kernel rellena ctl_id (un número dinámico)
    connect(s, sockaddr_ctl{ctl_id, unit})   unit = N+1 para utunN, 0 = el primero libre
    getsockopt(s, SYSPROTO_CONTROL, UTUN_OPT_IFNAME) -> "utun7"

Cada datagrama leído/escrito es un paquete IP con un prefijo de 4 bytes:
la familia de direcciones en orden de red (AF_INET = 2, AF_INET6 = 30).

Al cerrar el socket el kernel destruye la interfaz y TODAS sus rutas: la
limpieza de rutas que apuntan a la utun es automática.
"""

from __future__ import annotations

import errno
import fcntl
import socket
import struct
import subprocess

UTUN_CONTROL_NAME = b"com.apple.net.utun_control"
# _IOWR('N', 3, struct ctl_info)   ctl_info = { u_int32_t ctl_id; char ctl_name[96]; }
CTLIOCGINFO = 0xC0000000 | (struct.calcsize("I96s") << 16) | (ord("N") << 8) | 3
UTUN_OPT_IFNAME = 2
FAMILY = struct.Struct("!I")


class Utun:
    def __init__(self, unit: int | None = None) -> None:
        s = socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
        try:
            info = fcntl.ioctl(s.fileno(), CTLIOCGINFO,
                               struct.pack("I96s", 0, UTUN_CONTROL_NAME))
            ctl_id = struct.unpack_from("I", info)[0]
            s.connect((ctl_id, 0 if unit is None else unit + 1))   # EPERM sin root
            raw = s.getsockopt(socket.SYSPROTO_CONTROL, UTUN_OPT_IFNAME, 16)
            self.name = raw.split(b"\0", 1)[0].decode()
        except BaseException:
            s.close()
            raise
        s.setblocking(False)
        self.sock = s

    def fileno(self) -> int:
        return self.sock.fileno()

    def read_packets(self) -> list[tuple[int, bytes]]:
        """Vacía la cola: [(familia, paquete IP), ...]."""
        out = []
        while True:
            try:
                d = self.sock.recv(65535)
            except BlockingIOError:
                return out
            if len(d) > FAMILY.size:
                out.append((FAMILY.unpack_from(d)[0], d[FAMILY.size:]))

    def write(self, packet: bytes, family: int = socket.AF_INET) -> bool:
        """Entrega un paquete al kernel. Si la cola está llena se descarta
        (como haría un router): IP no garantiza entrega."""
        try:
            self.sock.send(FAMILY.pack(family) + packet)
            return True
        except BlockingIOError:
            return False
        except OSError as e:
            if e.errno == errno.ENOBUFS:
                return False
            raise

    def configure(self, local: str, peer: str, mtu: int) -> None:
        """Enlace punto a punto: crea también la ruta de host hacia `peer`."""
        subprocess.run(["ifconfig", self.name, "inet", local, peer,
                        "mtu", str(mtu), "up"], check=True)

    def close(self) -> None:
        self.sock.close()
