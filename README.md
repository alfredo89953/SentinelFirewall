# Sentinel L7 Firewall v2.0

Firewall anti-phishing / anti-malware de capa 7 para Windows 10/11. Corre en segundo plano,
inspecciona SNI (HTTPS) y Host (HTTP), compara contra inteligencia de amenazas y **corta la
conexión con TCP RST**.

## Instalación y ejecución

```powershell
cd C:\Users\alga8\Documents\Proyectos\SentinelFirewall
python -m pip install -r requirements.txt
start pythonw.exe sentinel_fw.pyw
```

Se solicita UAC una vez (WinDivert requiere administrador). El icono del escudo aparece en la
bandeja; doble clic abre el panel en `http://127.0.0.1:8765`.

Compatible con **Smart App Control**: solo se ejecuta el intérprete firmado `pythonw.exe`.
No hay `.bat`, `.exe` ni `venv`.

### Arranque automático sin UAC

```powershell
pythonw.exe sentinel_fw.pyw --install-autostart     # crea la Tarea Programada
pythonw.exe sentinel_fw.pyw --remove-autostart      # la elimina
```

La tarea corre al iniciar sesión con privilegios máximos (no vuelve a pedir UAC) y no se detiene
con batería.

### Pruebas

```powershell
python -m unittest discover -s tests -t . -v
```

Las pruebas (37) cubren parser TLS/HTTP, reensamblado de flujos, construcción de RST con
checksums y motor de reglas. No necesitan WinDivert.

## Estructura

```
SentinelFirewall/
├── sentinel_fw.pyw            Punto de entrada (lanzador mínimo)
├── requirements.txt
├── sentinel/
│   ├── app.py                 Orquestación y apagado ordenado
│   ├── config.py              Rutas y ajustes (data/config.json)
│   ├── packet_worker.py       Bucle WinDivert, veredicto, inyección de RST
│   ├── flows.py               Seguimiento de flujos y reensamblado de ClientHello
│   ├── parsers.py             TLS ClientHello (SNI/ECH) y HTTP Host
│   ├── packets.py             Constructor de TCP RST (IPv4/IPv6) con checksums
│   ├── threat_engine.py       Listas, feeds, veredictos y telemetría
│   ├── dashboard.py           Servidor HTTP local + API JSON (endurecido)
│   ├── web/                   index.html, app.js, style.css (CSP estricta)
│   ├── tray.py                Icono de bandeja
│   ├── notifier.py            Notificaciones nativas con cooldown
│   ├── autostart.py           Tarea Programada
│   ├── winutils.py            UAC, instancia única, message box
│   └── logging_setup.py       Log rotativo + auditoría JSONL
├── tests/
└── data/                      (se crea en el primer arranque)
    ├── config.json
    ├── custom_whitelist.txt / custom_blacklist.txt
    ├── cache/                 una caché por feed
    └── logs/
        ├── sentinel.log       log operativo (rotativo)
        └── audit.jsonl        un evento JSON por línea (UTC) -> SIEM
```

### Flujo de un paquete

```
WinDivert (outbound TCP 80/443 con payload, UDP 443)
   └─ UDP 443 ......................... descartado (fuerza fallback QUIC -> TLS/TCP)
   └─ TCP ─> FlowTracker (reensambla ClientHello, recuerda dominio por conexión)
          └─ ThreatEngine.evaluate(dominio, ip)   whitelist > blacklist > feeds
                 ├─ bloqueado ─> RST al cliente + RST al servidor, auditoría, toast
                 └─ permitido ─> w.send(packet)   (fail-open ante cualquier error)
```

## Qué cambió respecto a v1

| Problema | Solución |
|---|---|
| Notificaciones en bucle sin bloqueo real (`continue` silencioso) | Se inyectan TCP RST: el navegador falla al instante |
| SNI no detectado cuando el ClientHello se fragmenta | Reensamblado por flujo con parser incremental |
| Conexiones HTTP/2 ya abiertas seguían pasando | Dominio recordado por flujo y reevaluado en cada paquete |
| Reutilización de puerto efímero | Un nuevo ClientHello reinicia el flujo |
| Panel vulnerable a CSRF y DNS rebinding | Validación de Host/Origin, POST solo JSON, CSP, límite de cuerpo |
| XSS: el SNI llegaba a `innerHTML` | SNI validado + el panel solo usa `textContent` |
| URLs de feeds corruptas (formato markdown) | Corregidas |
| Whitelist/blacklist podían contradecirse | Una entrada vive en una sola lista |
| Coincidencia solo con los 2 últimos labels | Coincidencia por todos los sufijos (`evil.co.uk`) |
| Hilo nuevo por bloqueo + I/O en la ruta de paquetes | Cola + hilo de I/O (auditoría, toasts) |
| Escritura de listas no atómica | `tmp` + `os.replace` |
| Bloqueo por IP inexistente | Feeds con IPs (URLhaus) y reglas por IP |
| Feeds solo al arrancar | Refresco cada 6 h (configurable) |
| Sin instancia única | Mutex global |

## Configuración (`data/config.json`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `dashboard_port` | 8765 | Puerto del panel (siempre en 127.0.0.1) |
| `block_quic` | true | Descarta UDP/443 |
| `notifications` | true | Toasts de Windows |
| `notify_cooldown_s` | 5 | Cooldown por dominio |
| `feed_refresh_hours` | 6 | Intervalo de actualización |
| `feeds` | OpenPhish, URLhaus | Lista `{name, url}` (solo HTTPS) |
| `max_flows` / `flow_ttl_s` | 50000 / 1800 | Límites del seguimiento de flujos |

Si migras de v1, copia `custom_whitelist.txt` y `custom_blacklist.txt` a `data/`.

## Operación (SOC / NOC)

* **Estado del driver** visible en el panel: `PROTECCIÓN ACTIVA` o `SIN PROTECCIÓN (error: ...)`.
* **Auditoría JSONL** (`data/logs/audit.jsonl`), por ejemplo:
  `{"ts":"2026-12-02T15:04:05.123+00:00","sensor":"PC","event":"block","host":"chatgpt.com","protocol":"HTTPS","dst_ip":"104.18.x.x","rule_source":"custom","action":"tcp_reset"}`
  Eventos: `startup`, `shutdown`, `block`, `rule_change`, `feeds_updated`.
* **Métricas**: bloqueos, inspecciones, RST inyectados, QUIC descartado, ClientHello con ECH,
  actividad por minuto (30 min), top dominios bloqueados y estado de cada feed.

## Cómo bloquear ChatGPT

En el panel, "Bloqueo manual", añade: `chatgpt.com`, `openai.com`, `oaistatic.com`,
`oaiusercontent.com`. Cada entrada cubre sus subdominios.

Si sigue funcionando, mira `data/logs/sentinel.log`: si aparece
`ClientHello con ECH hacia ...`, el navegador cifra el SNI y no es visible. Desactiva ECH por
política y reinicia el navegador (CMD como administrador):

```bat
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v EncryptedClientHelloEnabled /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v EncryptedClientHelloEnabled /t REG_DWORD /d 0 /f
```

Verifica en `chrome://policy` / `edge://policy`. Si el navegador usa DNS sobre HTTPS tampoco
verás sus consultas DNS; desactívalo o fija la política `DnsOverHttpsMode`.

## Limitaciones conocidas

* **ECH** y **DoH** ocultan el destino: no se pueden resolver solo con inspección de SNI.
* Conexiones abiertas **antes** de iniciar el firewall no se cortan hasta que se vea un
  ClientHello nuevo (cierra y reabre el navegador).
* Solo TCP 80/443 y QUIC; otros puertos no se inspeccionan.
* El ClientHello repartido en varios *registros* TLS (muy raro) no se reensambla.
* El feed OpenPhish/URLhaus contiene URLs completas, pero el firewall bloquea por **dominio**:
  un feed que liste un dominio compartido legítimo puede producir falsos positivos
  (usa la lista blanca).
* Ante cualquier error interno el firewall **reenvía** el paquete (fail-open) para no cortar tu red.

## Seguridad del panel

Escucha solo en `127.0.0.1`. Rechaza `Host` y `Origin` ajenos, exige `application/json`
en POST, limita el cuerpo a 8 KB, sirve con CSP `default-src 'self'` y no usa scripts inline.
No hay autenticación: cualquier proceso local del usuario puede usar la API.
"# SentinelFirewall" 
