# Distraction Block

> **English summary.** Distraction Block is a free, open-source macOS app (Apple Silicon, macOS 13+) that blocks social networks system-wide — in every browser and every app — using a local DNS sinkhole, a pf firewall anchor and a managed `/etc/hosts` section, run by a small root daemon (`dblockd`). You choose a daily free allowance per network and a protection mode: **Suave** (an instant on/off switch) or **Total** (turning off takes 24 h; early per-network unlocks cost an escalating wait 5 → 15 → 30 → 60 min…). While protection is on, the rules are read-only. The UI is in Spanish. Install with the unsigned `.dmg` (or `.pkg`) from Releases; on macOS 15+ allow it in System Settings → Privacy & Security → Open Anyway. MIT licensed.

Distraction Block bloquea las redes sociales en todo el Mac —en cualquier navegador y en cualquier app— y te deja elegir cuánto tiempo libre quieres al día para cada una.

## Qué hace

- **Bloqueo en todo el sistema**: Instagram, Facebook, Threads, TikTok, X, Reddit, YouTube, Snapchat, LinkedIn, Pinterest, Twitch, Bluesky, Tumblr y los dominios que añadas tú («Personalizado»).
- **Tiempo libre diario** por red, de 0 a 240 min en pasos de 5 (el rango lo define el servicio y la app lo muestra). Con 0, la red está siempre bloqueada (valor por defecto). Un minuto cuenta como usado si hubo actividad DNS de esa red durante ese minuto: es una medida aproximada.
- **La hora no se puede trucar**: el servicio lleva su propia hora de confianza, que avanza con un reloj monótono que sigue contando en reposo y no cambia aunque cambies la fecha. Al arrancar parte de la última hora de confianza guardada (se guarda al menos cada minuto; la del Mac solo se usa en una instalación nueva) y, en segundo plano, se ajusta con la cabecera `Date` de una petición HTTPS (`www.apple.com`, luego `www.google.com` y `www.cloudflare.com`, con el `curl` de macOS) en cuanto hay red: TLS autentica al servidor, así que la red local no puede falsear la hora, y el puerto 443 casi nunca está bloqueado. Reintenta cada 30 s y luego se reajusta cada 4 h; hasta el primer ajuste tras arrancar, la app muestra «Reloj sin sincronizar». Así, adelantar la fecha —aunque reinicies sin red— no acaba esperas, no completa la desactivación de 24 h ni reinicia los contadores del día (un día nuevo empieza como mucho una vez cada 20 h, aunque cambies de zona horaria).
- **Dos modos de protección** (se eligen con la protección desactivada):
  - **Suave**: un interruptor que activas y desactivas al instante. Sin desbloqueos con espera.
  - **Total**: activarla es inmediato (la app pide confirmación); desactivarla exige solicitarlo y esperar **24 horas** (se puede cancelar). Mientras está activa puedes pedir desbloqueos por red con **espera creciente** («latencia de desbloqueo»): esperas y luego tienes el mismo tiempo de uso; cada desbloqueo del día alarga el siguiente (5 → 15 → 30 → 60 min y después se duplica). Una espera a la vez; cancelarla no cuesta nada.
- **Reglas bloqueadas mientras protege**: con la protección activa (en cualquier modo, incluida la espera de 24 h) el servicio rechaza cambios de redes, límites, dominios, escalera y modo. El tema sí se puede cambiar.
- Con la protección **desactivada** no se bloquea nada, pero el uso se sigue midiendo. Tras instalar, empieza desactivada en modo Suave para que configures tus reglas.
- **Aviso al intentar entrar**: si abres una red bloqueada (en cualquier navegador o app), la app muestra un pequeño aviso animado con el motivo y, en modo Total, un botón para pedir un desbloqueo. El navegador sigue mostrando su propio error detrás. Para poder avisarte, la app sigue abierta en segundo plano al cerrar su ventana (⌘Q la cierra del todo) y se abre oculta al iniciar sesión.
- **Historial** de 7 y 30 días con el tiempo por red y los intentos bloqueados (se guardan 90 días).

## Instalar

### Con el instalador (recomendado)

1. Descarga `DistractionBlock-x.y.z.dmg` desde *Releases* y ábrelo (también está el `.pkg` suelto, que es el mismo instalador).
2. Haz doble clic en **Instalar Distraction Block**. El instalador **no está firmado**, así que macOS lo bloqueará la primera vez: ve a **Ajustes del Sistema → Privacidad y seguridad**, pulsa **Abrir igualmente** junto al aviso de Distraction Block y confirma. (En macOS 13–14 también vale clic derecho → **Abrir** → **Abrir**.)
3. Sigue los pasos. Se instala la app en `/Applications` y el servicio `dblockd` como LaunchDaemon, que arranca enseguida.

La primera vez que abras la app puede que tengas que repetir el clic derecho → Abrir.

### Desde el código fuente

Requisitos: macOS en Apple Silicon, Rust estable (`rustup`), Xcode Command Line Tools y `cargo install tauri-cli --locked`.

```sh
sudo ./scripts/install.sh            # compila dblockd y lo instala como servicio
(cd app && cargo tauri build)        # genera target/release/bundle/macos/Distraction Block.app
./scripts/package.sh                 # genera target/pkg/DistractionBlock-x.y.z.pkg y .dmg
```

La app ofrece **Instalar servicio** si no lo encuentra y **Ajustes → Servicio → Desinstalar** (solo con la protección desactivada); ambos piden tu contraseña de administrador.

## Desinstalar

```sh
sudo ./scripts/uninstall.sh                 # o, sin el código fuente:
sudo "/Applications/Distraction Block.app/Contents/Resources/service.sh" uninstall
```

Detiene el servicio (que al pararse restaura DNS, cortafuegos, `/etc/hosts` y políticas de navegador) y, como red de seguridad, ejecuta `dblockd --restore`, que deshace con el mismo código lo que el estado guardado dice que se cambió (además, como al desinstalar no puede quedar ningún servicio sin internet, cualquier servicio que siga con el DNS en exactamente `127.0.0.1` vuelve a automático, aunque lo hubieras puesto tú). Luego borra sus archivos. Usa `--keep-data` para conservar ajustes e historial. Después, arrastra la app a la papelera.

## Cómo funciona

Todo lo hace `dblockd`, un daemon de root (LaunchDaemon `com.distractionblock.dblockd`, registro en `/Library/Logs/DistractionBlock/dblockd.log`):

1. **Sumidero DNS local**: escucha en `127.0.0.1:53` y `[::1]:53`. Solo cuando ya escucha, apunta el DNS de cada servicio de red a `127.0.0.1` (guardando antes los originales, también para sobrevivir a un cierre inesperado) y cada 5 s comprueba (con `scutil --dns`) que sigue así; si alguien lo cambió, lo restablece y vacía la caché DNS. Las consultas normales se reenvían sin cambios a los servidores del servicio de red principal (los manuales que tenía antes, luego los de la red: DHCP en IPv4 y RDNSS en IPv6) y, al final, 1.1.1.1 y 9.9.9.9. Las redes bloqueadas reciben `0.0.0.0` / `::` (y una respuesta vacía para HTTPS/SVCB). Las redes permitidas se reenvían con TTL máximo de 30 s para poder medir el uso.
2. **Anti-evasión**: NXDOMAIN para `use-application-dns.net` (Firefox desactiva su DoH) y `mask.icloud.com` (iCloud Private Relay), bloqueo de los servidores DNS-over-HTTPS conocidos y mientras la protección está activa, políticas de sistema en `/Library/Managed Preferences` que desactivan el DoH de los navegadores: `DnsOverHttpsMode = off` para Chrome (y Beta, Dev, Canary), Chromium, Brave, Edge y Vivaldi, y `DNSOverHTTPS` bloqueado para Firefox. Solo se escriben claves que no existían y solo se borran esas; si ya existe una política con otro valor (p. ej. de MDM), o un archivo de políticas que no se puede leer, se respeta sin tocarlo y la app lo avisa. Se comprueban cada minuto por si macOS las purga al iniciar sesión. Opera y Arc no documentan soporte de estas políticas y no se cubren. Al desactivar la protección se retiran, así que el navegador no muestra «gestionado por tu organización». Tras cada cambio de políticas se reinicia `cfprefsd` (lo relanza launchd) para que los navegadores abiertos las vean; es la práctica habitual de administración y solo ocurre cuando algo cambia.
3. **Cortafuegos pf** (ancla `com.apple/distractionblock`, sin tocar `/etc/pf.conf`):
   - tabla `<db_blocked>`: IP de dominios con IP propias (Meta, X, `googlevideo.com`, CDN de TikTok) mientras su red está bloqueada; las sesiones abiertas con ellas se cortan al momento. En redes servidas desde CDN compartidas (YouTube web, Reddit, LinkedIn…) solo se bloquea el DNS: una pestaña ya abierta puede seguir funcionando hasta que el navegador vuelva a conectar;
   - DoH (443/853) hacia resolutores públicos y DNS-over-TLS (853);
   - mientras el filtro DNS funciona, el resolutor del sistema (`_mdnsresponder`) solo puede enviar DNS a `127.0.0.1`, a los resolutores con dominio propio (p. ej. el DNS dividido de una VPN), a los de una VPN de túnel completo (interfaces `utun`/`ipsec`/`ppp`, y solo si la ruta hacia ese servidor pasa de verdad por el túnel) y a los DNS de la propia red (DHCP/RDNSS, que usa el asistente de portales cautivos); todo leído de `scutil --dns`. Así, poner `8.8.8.8` en Ajustes del Sistema no se salta el filtro; si pones a mano uno de los servidores permitidos, como mucho tendrás unos 5 s hasta que la comprobación lo revierta y vacíe la caché. Si pf rechaza esa regla, se avisa en la app.
   Las IP se reaprenden tras reiniciar (no se guardan) y se olvidan al cambiar de día salvo las que mantienen un bloqueo.
4. **/etc/hosts**: una sección gestionada con los dominios bloqueados y sus prefijos habituales (`www.`, `m.`, `mobile.`, `old.`, `new.`, `mbasic.`, `music.`, `np.`, `touch.`). Si el archivo no se puede leer, no se toca.
5. **Avisos**: como los nombres bloqueados apuntan a `0.0.0.0` / `::`, macOS entrega esas conexiones a quien escuche en `127.0.0.1` / `[::1]`. El servicio escucha ahí (solo en local, puerto 443; estas redes solo cargan por HTTPS), lee el nombre pedido (SNI de TLS) y cierra sin responder; no instala certificados ni sirve páginas. Solo cuentan la dirección principal y sus prefijos web (`www.`, `m.`…) de una red bloqueada ahora mismo, no el tráfico de fondo de apps (`i.instagram.com`, `graph.facebook.com`), y como mucho un aviso por red cada 3 min. La app lo consulta cada segundo y muestra la ventana de aviso; un LaunchAgent (`com.distractionblock.agent`) la abre oculta al iniciar sesión.
6. Tras cada cambio, vacía la caché DNS. Al recibir SIGTERM lo deja todo como estaba. Los fallos de cualquier capa (puerto 53 ocupado, `networksetup`, pf, `/etc/hosts`, políticas) se muestran en la app.

La app (Tauri 2) solo habla con el daemon por un socket Unix (`/var/run/dblockd.sock`) usando JSON por líneas.

### Estructura

```
crates/dblock/        biblioteca única + binario dblockd
  src/catalog.rs      redes y dominios, coincidencia de subdominios
  src/settings.rs     ajustes (redes, límites, escalera, dominios)
  src/rules.rs        máquina de estados pura (protección, límites, escalera, medianoche)
  src/clock.rs        hora de confianza (cabecera Date por HTTPS + reloj monótono)
  src/ips.rs          IP vistas para dominios con IP propias (tabla de pf)
  src/ipc.rs          protocolo y cliente IPC
  src/dns.rs          servidor DNS (hickory-proto)
  src/notice.rs       avisos de bloqueo (escucha local, SNI / Host)
  src/enforce/        efectos en el sistema tras el trait System (dnsconfig, pf, hosts, browsers)
  src/storage.rs      persistencia atómica en JSON
  src/daemon.rs       ejecución del daemon
  tests/              regresión y extremo a extremo (daemon real + DNS falso)
app/                  app Tauri (capa fina) y su interfaz en app/ui (HTML/CSS/JS sin bundler):
                      logic.mjs = lógica pura probada; app.js + styles.css = capa visual «Glass»; icons.svg = sprite local;
                      notice.html/.js/.css = ventana de aviso de bloqueo
app/resources/        service.sh (instalación única), plists del LaunchDaemon y del LaunchAgent
packaging/            instalador .pkg (textos, fondo, scripts pre/postinstall) y DMG (dmg/)
scripts/              install.sh, uninstall.sh, package.sh
```

### Desarrollo

```sh
cargo run -p dblock --bin dblockd -- --dev   # sin root: DNS en 127.0.0.1:5354, no toca el sistema
dig @127.0.0.1 -p 5354 instagram.com         # → 0.0.0.0
DBLOCK_DEV=1 cargo run -p distraction-block  # la app usa /tmp/dblockd-dev.sock
```

Opciones de prueba: `--dns`, `--notice` (en `--dev` no se abre ninguna escucha de avisos salvo que la pidas, p. ej. `--notice 127.0.0.1:8443`), `--socket`, `--state-dir`, `--upstream` y `--minute-secs`. Consulta [CONTRIBUTING.md](CONTRIBUTING.md).

## Limitaciones conocidas

- Un administrador puede desinstalarlo o cambiar la red en cualquier momento: es una ayuda para la voluntad, no un control parental.
- **VPN**: mientras una VPN de túnel completo está activa, su DNS no pasa por el filtro (se permite para no dejar el Mac sin DNS, p. ej. en VPN corporativas obligatorias) y la app muestra «VPN activa: el filtro DNS no se aplica». Los perfiles DNS cifrados del sistema (MDM, «Private Relay» si no se respeta el aviso, apps con DoH a resolutores no listados) también pueden saltarse el filtro; el bloqueo por IP solo cubre dominios con IP propias.
- Las IP solo se bloquean una vez vistas por el filtro; YouTube, Reddit y otras redes en CDN compartidas dependen solo del DNS, así que una sesión ya abierta puede durar hasta que el navegador reconecte.
- Portales cautivos (Wi-Fi de hoteles o aeropuertos): los DNS de la red están permitidos, así que el asistente de macOS funciona también en modo Total; el reenvío del filtro usa esos mismos servidores.
- Con el puerto 443 bloqueado la hora no se puede ajustar: el servicio sigue con la última hora conocida (nunca adelanta) y lo indica en la app.
- La medición de uso es aproximada: un minuto con alguna consulta DNS de esa red cuenta como usado, incluidas recargas en segundo plano.
- Los avisos usan el puerto local 443: si otro programa ya lo usa en `127.0.0.1` (p. ej. un servidor de desarrollo), no hay avisos (el bloqueo sigue igual); y si el servicio lo ocupa primero, ese programa no podrá abrirlo en `127.0.0.1`. Tras la instalación, el aviso funciona en cuanto abres la app o al siguiente inicio de sesión.
- Las marcas de las redes se muestran solo para identificarlas.
- Los dominios compartidos (`fbcdn.net`) solo se bloquean cuando todas sus redes están bloqueadas y no cuentan uso.
- El instalador y la app no están firmados ni notarizados.
- Al empaquetar localmente, macOS añade el atributo protegido `com.apple.provenance` y el `.pkg` incluye archivos `._*` inofensivos; en CI (release.yml) no ocurre.

## Licencia y créditos

[MIT](LICENSE). Iconos de [Lucide](https://lucide.dev) (ISC) y logotipos de [Simple Icons](https://simpleicons.org) (CC0), incluidos localmente en `app/ui/icons.svg` (regenerable con `scripts/gen-icons.py`). Ver [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Las marcas pertenecen a sus propietarios.
