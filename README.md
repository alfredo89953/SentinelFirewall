# Sentinel L7 Firewall v2.1

Firewall anti-phishing / anti-malware de capa 7 para Windows 10/11. Corre en segundo plano,
inspecciona SNI (HTTPS) y Host (HTTP), compara contra inteligencia de amenazas y **corta la
conexión con TCP RST**.

## Instalación y ejecución

```powershell
cd <ruta-donde-descomprimiste>\SentinelFirewall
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

Las pruebas (60) cubren parser TLS/HTTP, reensamblado de flujos, construcción de RST con
checksums, motor de reglas, inventario, alertas, heurísticas y parseo de feeds. No necesitan WinDivert.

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
│   ├── threat_engine.py       Listas, veredictos, inventario de dominios, alertas, telemetría
│   ├── feeds.py / hostnames.py  Parseo de feeds (texto, CSV URLhaus) y normalización
│   ├── heuristics.py          Señales de riesgo por dominio (punycode, marca, entropía...)
│   ├── procinfo.py            Atribución de conexiones a procesos (psutil)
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
    ├── domains.json           inventario persistente de dominios observados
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
| Feeds solo al arrancar | Refresco cada 6 h (configurable); ante un fallo, 3 intentos y nuevo ciclo a los 15 min |
| URLhaus devolvía error (endpoint retirado) | Soporte de Auth-Key, feed omitido sin clave y Phishing.Database como alternativa |
| Sin instancia única | Mutex global |

## Panel web: qué puedes ver

| Pestaña | Contenido |
|---|---|
| **Resumen** | Contadores, actividad por minuto (30 min), cifrado HTTPS vs HTTP, top procesos, top dominios bloqueados, listas, estado de feeds |
| **Tráfico en vivo** | Hasta 1000 eventos: hora, estado, protocolo, destino, **proceso**, riesgo, motivo, IP. Filtro Todo/Bloqueados y búsqueda. Exporta CSV |
| **Dominios** | **Inventario de todo lo inspeccionado**: visitas, bloqueos, primera/última vez, protocolos, IPs, procesos y señales. Ordena y filtra (riesgo, bloqueados, ECH, HTTP sin cifrar, nuevos). Persiste entre reinicios. Exporta CSV |
| **Alertas** | Coincidencias con feeds (alta), dominios sospechosos, ráfagas de bloqueo, destinos ocultos por ECH, fallos de feeds |

**Señales de riesgo** (heurísticas, no bloquean por sí solas): `suplantación-marca`
(p. ej. `paypal-login.top`), `punycode`, `alta-entropía` (posible DGA), `tld-riesgo`,
`muy-largo`, `muchos-subdominios`, `ip-directa`. Son pistas para el analista y pueden dar
falsos positivos.

**Atribución de procesos**: WinDivert no conoce el PID, así que `psutil` refresca la tabla de
sockets cada segundo. Las conexiones de menos de ~1 s pueden quedar sin proceso ("—").

**ECH**: Chrome y Edge envían una extensión ECH "GREASE" (falsa) en casi todas las conexiones,
así que su presencia no significa nada. Solo se marca `ECH` (y se alerta) cuando el SNI visible es
el nombre público de un proveedor de ECH (hoy `cloudflare-ech.com`): ahí el destino real va cifrado
y es tu punto ciego. La lista está en `ECH_PUBLIC_NAMES` (`parsers.py`).

## Feeds de amenazas

| Feed | Estado | Notas |
|---|---|---|
| `openphish` | activo | Sin clave |
| `phishing_database` | activo | Dominios de phishing activos (phish.co.za). Sin clave |
| `urlhaus` | **requiere Auth-Key** | abuse.ch retiró el endpoint anterior (devuelve error). La clave es gratuita en https://auth.abuse.ch/ |

Para activar URLhaus: pega tu clave en `data/config.json`, dentro del feed `urlhaus`
(`"auth_key": "..."`), y reinicia. Sin clave el feed se muestra como "omitido", no como error.
La clave se guarda en texto plano en esa carpeta y nunca se muestra en el panel ni en logs.
No pude verificar el formato exacto del CSV nuevo (su documentación exige iniciar sesión); el
parser detecta las columnas por cabecera. Si el feed falla, el panel muestra el motivo al pasar
el cursor sobre la etiqueta de estado.

Los feeds de phishing pueden listar dominios compartidos legítimos: usa la lista blanca.

## Configuración (`data/config.json`)

| Clave | Por defecto | Descripción |
|---|---|---|
| `dashboard_port` | 8765 | Puerto del panel (siempre en 127.0.0.1) |
| `block_quic` | true | Descarta UDP/443 |
| `notifications` | true | Toasts de Windows |
| `notify_cooldown_s` | 5 | Cooldown por dominio |
| `feed_refresh_hours` | 6 | Intervalo de actualización |
| `feeds` | OpenPhish, Phishing.Database, URLhaus | `{name, url, format, enabled, auth_key}` (solo HTTPS) |
| `domain_inventory_max` | 20000 | Dominios máximos en el inventario |
| `max_recent_events` | 1000 | Eventos en memoria |
| `max_flows` / `flow_ttl_s` | 50000 / 1800 | Límites del seguimiento de flujos |

Si migras de v1, copia `custom_whitelist.txt` y `custom_blacklist.txt` a `data/`.

## Operación (SOC / NOC)

* **Estado del driver** visible en el panel: `PROTECCIÓN ACTIVA` o `SIN PROTECCIÓN (error: ...)`.
* **Auditoría JSONL** (`data/logs/audit.jsonl`), por ejemplo:
  `{"ts":"2026-12-02T15:04:05.123+00:00","sensor":"PC","event":"block","host":"chatgpt.com","protocol":"HTTPS","dst_ip":"104.18.x.x","rule_source":"custom","action":"tcp_reset"}`
  Eventos: `startup`, `shutdown`, `block`, `alert`, `rule_change`, `feeds_updated`.
* **Métricas**: bloqueos, inspecciones, dominios únicos, RST inyectados, QUIC descartado, ECH,
  actividad por minuto, cifrado HTTPS/HTTP, top procesos y estado de cada feed.
* **Exportación**: CSV de eventos y de dominios desde el panel (neutraliza fórmulas de Excel).

## Cómo bloquear ChatGPT

En el panel, "Bloqueo manual", añade: `chatgpt.com`, `openai.com`, `oaistatic.com`,
`oaiusercontent.com`. Cada entrada cubre sus subdominios.

Si sigue funcionando, busca `cloudflare-ech.com` en la pestaña Dominios (o `ECH real` en
`data/logs/sentinel.log`): significa que el navegador cifra el destino. Desactiva ECH por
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
* El inventario muestra **dominios**, no URLs completas ni contenido: en HTTPS solo se ve el SNI.
* El ClientHello repartido en varios *registros* TLS (muy raro) no se reensambla.
* El feed OpenPhish/URLhaus contiene URLs completas, pero el firewall bloquea por **dominio**:
  un feed que liste un dominio compartido legítimo puede producir falsos positivos
  (usa la lista blanca).
* Ante cualquier error interno el firewall **reenvía** el paquete (fail-open) para no cortar tu red.

## Seguridad del panel

Escucha solo en `127.0.0.1`. Rechaza `Host` y `Origin` ajenos, exige `application/json`
en POST, limita el cuerpo a 8 KB, sirve con CSP `default-src 'self'` y no usa scripts inline.
No hay autenticación: cualquier proceso local del usuario puede usar la API.

## Seguridad al publicar en Git

`data/` contiene tu historial de navegación (`domains.json`, logs), el nombre de tu equipo
(`audit.jsonl`), tus listas y posibles claves (`config.json`). Está excluido por `.gitignore`;
solo se versiona `data/config.example.json`. Antes de cada push: `git status` y
`git diff --cached --stat`. Si ya subiste algo sensible, borrar el archivo no basta: está en el
historial; revoca la clave y limpia el historial con `git filter-repo`.

## Endurecimiento en Windows

La tarea programada ejecuta el script con **privilegios máximos**. Si el código o el Python que
lo ejecuta están en una carpeta donde tu usuario puede escribir, cualquier malware con tus
permisos podría modificarlos y obtener administrador en el siguiente inicio. Mitigación:
instala el proyecto en `C:\Program Files\SentinelFirewall` y usa un Python instalado "para todos
los usuarios" (también en Program Files), no el de `%LOCALAPPDATA%`. Pon la clave de URLhaus en
la variable de usuario `SENTINEL_URLHAUS_KEY` en lugar de `config.json`.
