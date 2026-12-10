"""Contraseña de la VPN en el llavero de macOS (llavero «inicio de sesión»).

Se usa /usr/bin/security, la herramienta de línea de órdenes de Keychain
Services. Limitación importante: la app «Contraseñas» guarda las contraseñas
web en el llavero de iCloud (data protection keychain), que `security` NO
puede leer; por eso la contraseña se copia una vez al llavero de inicio de
sesión con `--save-password` (como elemento genérico propio de fortivpn).

Con sudo, el proceso es root y el llavero es del usuario: la consulta se
lanza como el usuario real (SUDO_USER) dentro de su sesión (launchctl asuser).
"""

from __future__ import annotations

import os
import re
import subprocess

SECURITY = "/usr/bin/security"


def service_name(host: str) -> str:
    return f"ehuvpn: {host}"


def otp_service_name(host: str) -> str:
    return f"ehuvpn-otp: {host}"


def _as_user(args: list[str]) -> list[str]:
    """Si somos root vía sudo, ejecutar como el usuario que hizo sudo."""
    uid, user = os.environ.get("SUDO_UID"), os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and uid and user and user != "root":
        return ["launchctl", "asuser", uid, "sudo", "-u", user, "-H", *args]
    return args


def _run(args: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(_as_user(args), capture_output=True, text=True, timeout=20, **kw)


_ACCT = re.compile(r'"acct"<blob>="((?:[^"\\]|\\.)*)"')


def lookup(host: str, account: str | None = None,
           service: str | None = None) -> tuple[str, str] | None:
    """(usuario, contraseña) guardados para host, o None si no hay / no se puede leer."""
    base = [SECURITY, "find-generic-password", "-s", service or service_name(host)]
    if account:
        base += ["-a", account]
    try:
        if account is None:
            meta = _run(base)                 # sin -w: solo atributos (incluye el usuario)
            m = _ACCT.search(meta.stdout + meta.stderr)
            if meta.returncode != 0 or not m:
                return None
            account = m.group(1)
            base += ["-a", account]
        r = _run(base + ["-w"])
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return account, r.stdout.rstrip("\n")


def save_interactive(host: str, account: str) -> bool:
    """`security` pide la contraseña (dos veces) en la terminal: no pasa por argv ni por Python."""
    args = [SECURITY, "add-generic-password", "-U",
            "-s", service_name(host), "-a", account,
            "-l", f"ehuvpn ({host})",
            "-T", SECURITY,                  # security puede leerla sin diálogo
            "-w"]                            # -w al final y sin valor -> lo pide por teclado
    return subprocess.run(args).returncode == 0


def lookup_otp(host: str, account: str | None = None) -> str | None:
    """URI otpauth:// (o semilla base32) guardado para host."""
    found = lookup(host, account, otp_service_name(host))
    return found[1] if found else None


def _quote(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def store(service: str, account: str, secret: str, label: str) -> bool:
    """Guarda un secreto sin que aparezca en argv (visible en `ps`): la orden
    va por la entrada estándar de `security -i` (modo interactivo)."""
    if "\n" in secret or "\r" in secret:
        raise ValueError("el secreto no puede tener saltos de línea")
    line = " ".join(["add-generic-password", "-U", "-s", _quote(service),
                     "-a", _quote(account), "-l", _quote(label),
                     "-T", SECURITY, "-w", _quote(secret)]) + "\n"
    r = subprocess.run([SECURITY, "-i"], input=line, capture_output=True, text=True)
    return r.returncode == 0 and "error" not in (r.stdout + r.stderr).lower()


def delete(host: str, service: str | None = None) -> bool:
    r = subprocess.run([SECURITY, "delete-generic-password", "-s", service or service_name(host)],
                       capture_output=True, text=True)
    return r.returncode == 0


def find_in_export(path: str, match: str = "loginsso.ehu") -> tuple[str, str, str | None]:
    """Busca en el CSV de «Exportar contraseñas» (app Contraseñas / Safari) la
    fila del sitio `match` y devuelve (usuario, contraseña, otpauth|None).

    Columnas de Apple: Title, URL, Username, Password, Notes, OTPAuth. Por si
    cambian o se traducen, también se aceptan nombres en español y se busca
    el otpauth:// en cualquier columna.
    """
    import csv

    def col(row: dict, *names: str) -> str:
        low = {(k or "").strip().lower(): (v or "") for k, v in row.items()}
        for n in names:
            if low.get(n):
                return low[n].strip()
        return ""

    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.DictReader(f)
                if any(match in (v or "").lower() for v in r.values())]
    if not rows:
        raise LookupError(f"no hay ninguna entrada de {match} en {path}")
    for r in rows:                                   # preferir la que trae OTP
        otp = next((v.strip() for v in r.values() if (v or "").strip().startswith("otpauth://")), None)
        if otp or r is rows[-1]:
            user = col(r, "username", "nombre de usuario", "usuario")
            password = col(r, "password", "contraseña")
            if not user or not password:
                raise LookupError("la entrada no tiene usuario o contraseña")
            return user, password, otp
    raise AssertionError
