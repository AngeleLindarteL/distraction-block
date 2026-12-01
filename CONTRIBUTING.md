# Contribuir

¡Gracias por tu interés! Las contribuciones (issues, PR, traducciones) son bienvenidas.

## Entorno

- macOS en Apple Silicon, Rust estable (`rustup`), Node 20+ (solo para los tests de la interfaz).
- `cargo install tauri-cli --locked` para empaquetar la app; `cargo install cargo-mutants --locked` para los tests de mutación.

## Comprobaciones (las mismas que la CI)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace          # unitarios + tests/regression.rs + tests/e2e.rs
node --test app/ui/logic.test.mjs             # lógica de la interfaz
cargo mutants -j 4              # opcional (~10 min; en CI solo a mano, en 4 partes); exclusiones en .cargo/mutants.toml
```

## Principios

- **Monolito modular sencillo**: una biblioteca (`crates/dblock`) con módulos bien delimitados y la app Tauri como capa fina. Nada de abstracciones especulativas ni código duplicado.
- **Lógica pura sin E/S**: `catalog`, `settings`, `rules` reciben el tiempo inyectado (`Clock`). Los efectos en el sistema pasan por el trait `enforce::System`; el modo `--dev` es otra implementación (`DryRun`), no un `if dev` repartido.
- **El DNS nunca debe caer**: cualquier error en una consulta responde SERVFAIL; nada de `unwrap` en esa ruta.
- **Avisos opcionales**: `notice` solo escucha en loopback y sus fallos se registran sin afectar al DNS ni al bloqueo; los parsers (SNI, `Host`) son funciones puras con tests de entradas truncadas y basura.
- **Una sola fuente**: colores, rango de límites, motivo de bloqueo de ajustes y si se puede desbloquear los calcula el servicio y van en `Status`; la UI no los recalcula.
- **Interfaz**: la lógica pura de la UI vive en `app/ui/logic.mjs` y se prueba con `node --test`; `app.js` solo pinta. Textos visibles en español.
- **Instalación**: `app/resources/service.sh` es la única implementación de instalar/detener/desinstalar (servicio y LaunchAgent de la app); la usan la app, el `.pkg` y los scripts.
- Cada bug corregido añade un caso con nombre en `crates/dblock/tests/regression.rs`.

## Commits y PR

Mensajes en imperativo y PR pequeños, con la descripción del cambio y cómo se ha probado.
