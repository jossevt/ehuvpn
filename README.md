# ehuvpn

> 🍎 **Solo funciona en macOS.** Usa piezas propias del Mac: la interfaz
> `utun`, `scutil` para el DNS, el llavero y la barra de menús. No funciona en
> Windows ni en Linux.

Cliente para la **VPN de la UPV/EHU** (`vpn2.ehu.eus`, SSL VPN de Fortinet) en
**macOS**, desde la terminal. Sustituye a FortiClient:

- **Conecta en un par de segundos.** FortiClient tarda como mínimo 3 minutos.
- **Una orden:** `ehuvpn up` para conectar y `ehuvpn down` para desconectar.
- **Sin escribir nada:** la contraseña y el código de 6 cifras (OTP) se toman
  del llavero de macOS.
- **Se reconecta sola**, sin pedir el código otra vez, si se corta la wifi o
  cierras la tapa.
- **Icono en la barra de menús** mientras está conectada.
- Al desconectar, deja las rutas y el DNS exactamente como estaban.

> Proyecto personal y educativo, sin relación oficial con la UPV/EHU ni con
> Fortinet. Úsalo respetando las normas de uso de la universidad.

## Requisitos

- macOS (probado en macOS 26, Apple Silicon).
- `python3` 3.9 o superior. El que trae macOS sirve.
- Command Line Tools de Xcode (`xcode-select --install`), solo para el icono
  de la barra de menús.
- Una cuenta de la UPV/EHU con acceso a la VPN y el segundo factor activado.

## Instalación

```sh
git clone https://github.com/jossevt/ehuvpn.git
cd ehuvpn

# 1. Poner la orden `ehuvpn` en el PATH
mkdir -p ~/.local/bin
ln -s "$PWD/bin/ehuvpn" ~/.local/bin/ehuvpn
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc   # si ~/.local/bin no estaba ya en el PATH
exec zsh

# 2. Permitir conectar sin la contraseña de administrador (la pide una última vez)
ehuvpn instalar
```

`ehuvpn instalar` también compila el icono de la barra de menús; la primera
vez tarda unos 40 s. **Repítelo cada vez que actualices el código**
(`git pull`). Si no lo haces, `ehuvpn` te avisa.

## Guardar las credenciales (una vez)

Hay dos opciones.

### Opción A: importarlas de la app Contraseñas (contraseña y OTP)

Si tienes la contraseña de la EHU en la app **Contraseñas** del Mac **con el
código de verificación** (el campo «Código» que cambia cada 30 s), `ehuvpn`
puede calcular el OTP él solo:

1. En la app Contraseñas: **Archivo → Exportar todas las contraseñas…** y
   guarda el fichero, por ejemplo, en Descargas.
2. Importa la entrada de la EHU (sin sudo):
   ```sh
   ehuvpn importar ~/Downloads/Contraseñas.csv
   ```
   Busca la entrada `loginsso.ehu…`, guarda usuario, contraseña y semilla del
   OTP en tu llavero, y muestra el código actual: **compáralo con el de la
   app**, deben coincidir.
3. Cuando pregunte si borra el CSV, **di que sí**: el fichero tiene todas tus
   contraseñas sin cifrar.

> Con la contraseña y la semilla del OTP en el mismo Mac, el segundo factor
> deja de proteger frente a quien acceda a tu sesión del portátil. Si
> prefieres escribir el código cada vez, usa la opción B o `ehuvpn up --ask-otp`.

### Opción B: solo la contraseña (el OTP lo escribes tú)

```sh
ehuvpn guardar-clave -u TU_USUARIO_LDAP
```

Escribe o pega la contraseña dos veces; no se ve al escribir. Al conectar,
`ehuvpn` te pedirá solo el código de 6 cifras.

En los dos casos, los datos se guardan **solo en el llavero de tu Mac**: el
elemento «ehuvpn: vpn2.ehu.eus» en *Acceso a Llaveros*. No se escriben en
ningún fichero del proyecto.

## Uso diario

```sh
ehuvpn up        # conectar; devuelve la terminal y sigue en segundo plano
ehuvpn status    # ¿está conectada? IP, tiempo activa, DNS
ehuvpn down      # desconectar
```

| Orden | Qué hace |
|---|---|
| `ehuvpn up` | Conecta y sigue en segundo plano (puedes cerrar la terminal) |
| `ehuvpn down` | Desconecta y restaura rutas y DNS |
| `ehuvpn status` | Estado de la conexión |
| `ehuvpn log` | Sigue el registro (`/var/log/ehuvpn.log`); sal con Ctrl+C sin cortar la VPN |
| `ehuvpn restart` | `down` + `up` |
| `ehuvpn fg` | Conecta en primer plano; Ctrl+C para salir |
| `ehuvpn test` | Conecta, prueba DNS, ping y HTTPS, y se desconecta |
| `ehuvpn comprobar-clave` | Comprueba la contraseña guardada en local, sin gastar intentos en el servidor |
| `ehuvpn guardar-otp` | Guarda a mano la semilla del OTP (`otpauth://…` o texto base32) |
| `ehuvpn olvidar-clave` | Borra la contraseña y la semilla del llavero |
| `ehuvpn desinstalar` | Quita el permiso de sudo sin contraseña |
| `ehuvpn help` | Ayuda |

Opciones útiles de `up` y `fg`:

- `--ask-otp`: pide el código a mano aunque haya semilla guardada.
- `--no-keychain`: no usa el llavero y pide usuario y contraseña.
- `-v`: muestra todo el detalle del protocolo.
- `--route 10.0.0.0/8`: modo parcial; solo esas redes van por la VPN.

### Icono de la barra de menús

Mientras la VPN está conectada aparece un **escudo con candado** arriba a la
derecha. Sale atenuado y con «!» mientras se reconecta. Su menú muestra la IP,
el tiempo conectada y los DNS, y tiene **Ver log** y **Desconectar**. El icono
desaparece solo al desconectar.

## Problemas frecuentes

- **«credenciales incorrectas»:** la contraseña guardada no es la buena.
  Compruébala con `ehuvpn comprobar-clave` y corrígela con
  `ehuvpn guardar-clave -u TU_USUARIO_LDAP`. **No reintentes en bucle.**
- **«bloqueado por demasiados intentos fallidos»:** el servidor bloquea unos
  minutos tras varios fallos. Espera unos 10 minutos.
- **«Ya hay una VPN activa»:** usa `ehuvpn down` antes.
- **Sin internet después de un cierre brusco** (apagón, `kill -9`):
  `ehuvpn down` restaura rutas y DNS a partir del fichero de estado.
- **macOS pide permiso para acceder al llavero:** pulsa **«Permitir siempre»**.
- **«el código ha cambiado desde la instalación»:** ejecuta `ehuvpn instalar`.

## Limitaciones

- Solo macOS.
- Solo IPv4: el servidor no ofrece IPv6 por el túnel.
- No usa DTLS: todo va por TLS sobre TCP.

## Para curiosos

Cómo funciona por dentro (autenticación, túnel, PPP, interfaz utun, rutas y
DNS, reconexión) en [docs/TECNICO.md](docs/TECNICO.md). Pruebas sin red:

```sh
python3 -m unittest
```
