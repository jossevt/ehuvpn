# ehuvpn: detalles técnicos

Cliente escrito en Python **solo con la biblioteca estándar**, hecho para la
asignatura *Diseño de Aplicaciones de Red*. El objetivo es entender cada capa
(TCP, TLS, HTTP, PPP) implementándola a mano. Para usarlo, mira el
[README](../README.md).

## Cómo encaja todo

- **Icono de la barra de menús:** es una mini app en Swift
  (`menubar/EhuVpnMenu.swift`), porque AppKit no está en la biblioteca estándar
  de Python. fortivpn la lanza como tu usuario al conectar. La app lee cada 2 s
  el fichero de estado y se cierra sola cuando la VPN termina.
- **Sin contraseña de sudo:** `ehuvpn instalar` copia el código a
  `/usr/local/lib/ehuvpn` (propiedad de root) y añade `/etc/sudoers.d/ehuvpn`,
  que permite **solo** `/usr/bin/python3 -I /usr/local/lib/ehuvpn/ehuvpn-root.py …`.
  No se autoriza la carpeta del proyecto ni el Python de Homebrew porque tu
  usuario puede modificarlos: cualquier programa tuyo conseguiría root sin
  preguntar. El Python del sistema (3.9, LibreSSL) negocia TLS 1.2; el de
  Homebrew, TLS 1.3.
- **Llavero:** la app *Contraseñas* guarda las contraseñas en el llavero de
  iCloud, que `security` no puede leer. Por eso se copian una vez al llavero
  *inicio de sesión* como elementos propios («ehuvpn: vpn2.ehu.eus» y
  «ehuvpn-otp: vpn2.ehu.eus»). Los secretos se pasan por la entrada estándar
  de `security -i`, nunca como argumentos (que se verían en `ps`). Con sudo,
  la lectura se hace como el usuario real (`launchctl asuser … sudo -u …`).
- **OTP automático:** el código de 6 cifras es un TOTP (RFC 6238); está
  implementado en `fortivpn/totp.py` con `hmac`.

## Uso directo de `python3 -m fortivpn`

### Fase 1: autenticación

```sh
python3 -m unittest -v                         # pruebas sin red
# (si hay contraseña en el llavero se usa; --no-keychain para pedirla)
python3 -m fortivpn -v                         # login + 2FA, muestra config y hace logout
python3 -m fortivpn -v --show-xml              # además imprime el XML de configuración
python3 -m fortivpn --keep-cookie ~/.svpncookie   # guarda SVPNCOOKIE (0600) sin cerrar sesión
```

Opciones: `--host` (por defecto `vpn2.ehu.eus`), `--port` (443), `-u/--user`.

### Fase 2: túnel en modo sniffer

```sh
python3 -m fortivpn --sniff 40                 # abre el túnel y muestra 40 s de tramas PPP sin contestar
python3 -m fortivpn -v --sniff 40              # ídem con volcado hexadecimal de cada trama
python3 -m fortivpn --cookie ~/.svpncookie --sniff 40   # reutiliza una cookie guardada (sin OTP)
```

Observado: el FortiGate no habla primero ni retransmite; hay que enviarle un LCP Conf-Req.

### Fase 3: LCP + IPCP

```sh
python3 -m fortivpn --ppp 60                   # negocia hasta OPENED, responde Echo 60 s y cierra con Term-Req
python3 -m fortivpn -v --ppp 60                # ídem con volcados hexadecimales
```

Observado: OPENED en ~0,1 s; servidor 10.0.8.20; no manda Echo ni IPv6CP.

### Fases 4-5: VPN completa

```sh
sudo python3 -m fortivpn --up                          # túnel completo: todo IPv4 + DNS por la VPN
sudo python3 -m fortivpn --up --route 10.0.0.0/8       # split: solo 10/8 y los DNS por la VPN
sudo python3 -m fortivpn --down                        # para la VPN activa / restaura tras kill -9
```

`--up` (túnel completo): ruta de host al gateway por el router original, `0.0.0.0/1` +
`128.0.0.0/1` por la utun y DNS del XML en un servicio de red propio ligado a la utun
(`State:/Network/Service/fortivpn`, con scutil).
Cada cambio se apunta en `/var/run/fortivpn.json`. Al salir (Ctrl+C, `kill`, cerrar la
terminal o `--down`) se restaura todo, se hace logout y se elimina la utun.
Limitación conocida: el IPv6 no va por el túnel (el servidor no negocia IPV6CP).

### Fase 6: detección de caídas y reconexión

- **DPD**: tras 10 s sin recibir nada, LCP Echo-Req; 3 sin respuesta = enlace muerto.
- **Reconexión**: si cae el TLS (o DPD, o Term-Req del servidor), se reabre TLS+PPP
  **por IP** con la misma cookie, sin tocar utun/rutas/DNS, con espera creciente
  durante la ventana de 255 s (`tun-user-ses-timeout`). Si el servidor rechaza la
  cookie, se cierra todo limpiamente (hace falta login con OTP).
- Pruebas en vivo: `sudo kill -USR1 <pid>` corta el TLS; `sudo kill -USR2 <pid>`
  activa/desactiva un "agujero negro" para ver actuar al DPD. Ctrl+T muestra el estado.

> La cookie guardada equivale a una sesión abierta: no la compartas y bórrala al terminar.

## Fases

1. **Autenticación** (hecha): `POST /remote/logincheck` (usuario+contraseña → desafío 2FA → OTP),
   cookie `SVPNCOOKIE`, `GET /remote/fortisslvpn_xml`, `GET /remote/logout`.
2. **Apertura del túnel** con socket TLS propio: `GET /remote/sslvpn-tunnel` con la cookie
   (sin respuesta HTTP) y lectura de tramas
   `len total(2B) | 0x50 0x50 | len PPP(2B) | proto PPP(2B) | payload` en modo *sniffer*.
3. **LCP/IPCP** mínimo hasta OPENED (MRU 1351, Magic, IP del XML).
4. **Interfaz utun** en macOS (`PF_SYSTEM`/`SYSPROTO_CONTROL`, prefijo AF_INET de 4 bytes) + bucle `select`.
5. **Rutas y DNS** (`route`, `scutil`), restaurando todo al salir.
6. **Extras**: DPD/keepalive, reconexión, DTLS.

## Estructura

```
fortivpn/auth.py      # fase 1: TLS + HTTP + parseo de desafío y XML
fortivpn/tunnel.py    # fase 2: socket TLS del túnel + entramado 0x5050
fortivpn/ppp.py       # PPP: decodificación y negociación LCP/IPCP (sans-IO)
fortivpn/tun_macos.py # fase 4: interfaz utun (PF_SYSTEM / SYSPROTO_CONTROL)
fortivpn/vpn.py       # fase 4: bucle select() túnel <-> PPP <-> utun
fortivpn/routes_dns.py# fase 5: rutas, DNS (scutil), estado y restauración
fortivpn/cli.py       # interfaz de línea de órdenes (python3 -m fortivpn)
fortivpn/keychain.py  # contraseña y semilla OTP en el llavero (/usr/bin/security)
fortivpn/totp.py      # códigos TOTP (RFC 6238) con hmac de la biblioteca estándar
bin/ehuvpn            # atajo: ehuvpn up / down / status / log
bin/install-root.sh   # ehuvpn instalar: copia de root + regla sudoers
bin/ehuvpn-root.py    # lanzador de esa copia
menubar/EhuVpnMenu.swift # icono de la barra de menús (AppKit)
tests/                # pruebas sin red (python3 -m unittest -v)
```
