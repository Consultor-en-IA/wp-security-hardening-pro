# WP Security Hardening Pro

![WordPress](https://img.shields.io/badge/WordPress-6.0%20--%206.8-21759b?logo=wordpress&logoColor=white)
![PHP](https://img.shields.io/badge/PHP-7.4%20--%208.4-777bb4?logo=php&logoColor=white)
![Version](https://img.shields.io/badge/Version-1.9.0-success)
![License](https://img.shields.io/badge/License-GPL--2.0--or--later-blue)
![Website](https://img.shields.io/badge/Website-meridianset.com-0f172a)

[English](#english) · [Español](#español)

![WP Security Hardening Pro — Protección activa](docs/proteccion-activa.png)
*Main screen ("Protección activa") — zero configuration required.*

---

## English

**Install, activate, and forget.** **WP Security Hardening Pro** is a zero-config WordPress security and hardening plugin designed to block malicious requests, protect logins, harden uploads, and monitor file integrity from day one—without breaking your site or locking out legitimate visitors behind CDNs and proxies.

> **Note:** No security plugin can guarantee 100% protection against every threat; always keep regular off-site backups before making changes.

Aggressive or potentially breaking options remain disabled by default and are neatly organized under the **Advanced** tab.

### Key Features

- **Early WAF & Request Shield (`init` priority `-998`)**
  - Blocks scans for sensitive files and backups (`.env`, `.git`, `wp-config`, `.sql`/`.zip` archives, `phpinfo`, and PHP shells inside `uploads`).
  - Stops obvious SQLi, XSS, LFI, and path-traversal payloads in URLs and query strings (including array parameters such as `?a[]=...`).
  - Filters known vulnerability scanners (`sqlmap`, `nikto`, `WPScan`), anomalous HTTP methods, abusive XML-RPC methods, user enumeration, and login attempts using non-existent or common usernames.
  - On fresh installations, blocks malicious requests individually (`HTTP 403`) **without auto-banning entire IPs by default**—making it safe behind Cloudflare, CDNs, and reverse proxies.
- **Safe-by-Design Exemptions**
  - Never blocks authenticated `wp-admin` users, allowlisted IPs/CIDRs, WP-Cron, or WP-CLI.
  - Does not inspect POST form bodies or geo-block countries/ranges.
- **Login & Brute-Force Protection**
  - Fixed-window login rate limiting by IP, username, and IP+username pair.
  - Optional automatic blocking of repeat-offender IPs from the main screen.
  - Optional custom login URL slug to hide `wp-login.php` and restrict anonymous `wp-admin` access.
- **Built-in TOTP Two-Factor Authentication (2FA)**
  - TOTP codes with recovery codes and per-account+IP attempt throttling.
  - TOTP secrets encrypted with **AES-256-GCM**.
  - Disables WordPress Application Passwords automatically for accounts with 2FA enabled.
- **Upload Hardening & Heuristic Malware Scanner**
  - Rejects executable extensions and double-executable filenames while allowing safe filenames (e.g., `logo.inc.png`).
  - Scans uploaded files for disguised PHP code inside innocent extensions and scripted SVG/HTML content.
  - Applies managed `.htaccess` rules for `wp-content/uploads/` (`# BEGIN WSHP Upload PHP Protection`) and root sensitive files (`# BEGIN WSHP Sensitive Files Protection`).
- **Security Headers**
  - Configurable `Content-Security-Policy` (`Report-Only` or `Enforce`).
  - Optional `Strict-Transport-Security` (HSTS).
  - Editable `Permissions-Policy` that stays compatible with payment iframes (Apple Pay / Google Pay) by default.
  - Adds `COOP`, `X-Permitted-Cross-Domain-Policies`, admin security headers, and `nocache_headers` on login pages.
- **Registration & Comment Protection**
  - Honeypot field, disposable email blocking, and configurable per-IP/hour registration limit (default: `10/h`).
  - Sends comments containing excessive spam links straight to spam.
- **Audit Log, File Integrity & Multisite Support**
  - Event audit log with configurable retention and rate-limited email alerts.
  - Daily file integrity baseline scanning with batched database inserts.
  - Trusted proxies (IP/CIDR) support to accurately detect real client IPs behind CDNs.
  - Full WordPress Multisite compatibility and clean uninstallation via [`uninstall.php`](uninstall.php).

### Installation

1. **Back up** your site and keep an administrator session open in another tab.
2. Download or package this plugin directory and upload it via **Plugins > Add New > Upload Plugin**, or clone the repository into `wp-content/plugins/`.
3. Activate **WP Security Hardening Pro**.
4. Open **Settings > Security Hardening** and verify that the main screen shows **Protección activa** (Active protection).

### Upgrading from 1.8.x

Existing settings are preserved on upgrade. If your site was running in *log-only* mode, it stays in *log-only* mode until you explicitly click **Aplicar protección recomendada** (Apply recommended protection) on the main screen.

> **Folder slug note:** If upgrading an existing installation uploaded from the official ZIP package, keep the historical plugin directory name `wp-security-hardening-pro-meridianset-1.3.4` so WordPress replaces it in place and preserves all settings.

### Recovery

Deactivating the plugin **from the WordPress admin dashboard** automatically removes its managed `.htaccess` blocks and scheduled cron hook.

If you rename the plugin folder via FTP/cPanel instead, deactivation hooks do not fire—manually remove the blocks delimited by:
- `# BEGIN WSHP Sensitive Files Protection` ... `# END WSHP Sensitive Files Protection` in the root `.htaccess`
- `# BEGIN WSHP Upload PHP Protection` ... `# END WSHP Upload PHP Protection` in `wp-content/uploads/.htaccess`

### Developer Hooks

| Filter | Purpose |
| --- | --- |
| `wshp_client_ip` | Filter the detected client IP address (`apply_filters('wshp_client_ip', $ip)`). |
| `wshp_strict_login_identifier_check` | Control strict login identifier enforcement (`apply_filters('wshp_strict_login_identifier_check', true, $user, $username)`). |

### Requirements

- **WordPress:** 6.0 or higher (tested up to 6.8)
- **PHP:** 7.4 or higher (compatible with PHP 8.1 – 8.4)
- **Multisite:** Supported

### Official Website & Support

For documentation, updates, support, and more WordPress tools, visit **[meridianset.com](https://meridianset.com)**.

### License

This project is licensed under the **GNU General Public License v2.0 or later (`GPL-2.0-or-later`)** — see the [`LICENSE`](LICENSE) file for details.

---

## Español

**Instalar, activar y olvidar.** **WP Security Hardening Pro** es un plugin de seguridad y endurecimiento para WordPress pensado para cortar accesos maliciosos, proteger el login y las subidas y vigilar la integridad de archivos desde el primer día, sin necesidad de configuración previa y sin bloquear tu web tras un CDN o proxy.

> **Aviso:** Ningún plugin de seguridad promete protección total; mantén siempre copias de seguridad periódicas antes de realizar cambios.

Las opciones delicadas o potencialmente conflictivas vienen **desactivadas por defecto** y todo lo técnico está ordenado en la pestaña **Avanzado**.

### Características principales

- **Cortafuegos temprano (WAF, `init` prioridad `-998`)**
  - Corta escaneos de rutas y copias sensibles (`.env`, `.git`, `wp-config`, backups `.sql`/`.zip`, `phpinfo`, shells en `uploads`).
  - Bloquea inyecciones SQLi, XSS, LFI y *path traversal* obvias en URL/query (incluyendo parámetros tipo array como `?a[]=...`).
  - Filtra escáneres conocidos (`sqlmap`, `nikto`, `WPScan`), métodos HTTP anómalos, métodos XML-RPC de abuso, enumeración de usuarios e intentos de login con usuarios inexistentes o comunes.
  - En instalaciones nuevas bloquea petición a petición (`HTTP 403`) **sin auto-banear IP enteras por defecto**, evitando cierres accidentales tras Cloudflare u otros proxies.
- **Exenciones seguras por diseño**
  - Nunca actúa contra usuarios autenticados en `wp-admin`, IP/CIDR en lista blanca, WP-Cron ni WP-CLI.
  - No inspecciona el cuerpo de formularios POST ni bloquea países o rangos.
- **Protección de login y fuerza bruta**
  - *Rate limiting* con ventana fija por IP, por usuario y por pareja IP+usuario.
  - Bloqueo automático opcional de IP reincidentes desde la pantalla principal.
  - Ruta personalizada de acceso opcional para ocultar `wp-login.php` y el acceso anónimo a `wp-admin`.
- **Autenticación en dos pasos (2FA TOTP)**
  - Códigos TOTP con códigos de recuperación y límite de intentos por cuenta+IP.
  - Secretos cifrados con **AES-256-GCM**.
  - Desactiva *Application Passwords* automáticamente en cuentas con 2FA activo.
- **Endurecimiento y escáner heurístico de subidas**
  - Bloquea extensiones ejecutables y dobles extensiones peligrosas sin afectar nombres legítimos (p. ej. `logo.inc.png`).
  - Detecta código PHP disfrazado en extensiones inocentes y SVG/HTML con scripts.
  - Reglas `.htaccess` administradas para `wp-content/uploads/` (`# BEGIN WSHP Upload PHP Protection`) y archivos sensibles en la raíz (`# BEGIN WSHP Sensitive Files Protection`).
- **Cabeceras de seguridad**
  - `Content-Security-Policy` configurable (`Report-Only` o `Enforce`).
  - `Strict-Transport-Security` (HSTS) opcional.
  - `Permissions-Policy` editable y compatible por defecto con iframes de pago (Apple Pay / Google Pay).
  - Añade `COOP`, `X-Permitted-Cross-Domain-Policies`, cabeceras en `wp-admin` y `nocache_headers` en el login.
- **Registro y comentarios**
  - Honeypot, bloqueo de correos desechables y límite configurable de registros por IP/hora (por defecto: `10/h`).
  - Envía a spam comentarios con enlaces masivos.
- **Auditoría, integridad y Multisite**
  - Registro de eventos con retención configurable y alertas por correo con límite.
  - Escaneo diario de integridad de archivos frente a línea base.
  - Soporte de proxies de confianza (IP/CIDR) para obtener la IP real tras CDN.
  - Compatible con WordPress Multisite y desinstalación limpia mediante [`uninstall.php`](uninstall.php).

### Opciones delicadas desactivadas por defecto

Para evitar romper tu sitio, las siguientes opciones permanecen desactivadas hasta que las actives manualmente en **Avanzado**: auto-baneo de IP, ruta personalizada de login, 2FA forzado para administradores, CSP en modo *Enforce*, HSTS, bloqueo de XML-RPC, bloqueo de páginas de autor, identificador estricto de login, bloqueo de subidas SVG/HTML y duración máxima de sesión admin.

### Instalación y actualización

1. Haz una **copia de seguridad** y mantén abierta una sesión de administrador en otra pestaña.
2. Sube el plugin desde **Plugins > Añadir nuevo > Subir plugin** (o clona este repositorio en `wp-content/plugins/`).
3. Activa **WP Security Hardening Pro**.
4. Abre **Ajustes > Security Hardening**: debe mostrar **Protección activa**.

- **Si actualizas desde 1.8.x:** tus ajustes se respetan. Si estabas en modo «sólo registrar», seguirás así hasta pulsar **Aplicar protección recomendada**.
- **Nota sobre la carpeta:** al actualizar desde el ZIP oficial, la carpeta conserva el slug histórico `wp-security-hardening-pro-meridianset-1.3.4` para que WordPress reemplace la instalación existente sin perder ajustes.

### Recuperación

Desactivar el plugin **desde el panel de WordPress** retira automáticamente sus bloques `.htaccess` y su tarea cron. Si renombras la carpeta por FTP/cPanel, borra manualmente los bloques entre:
- `# BEGIN WSHP Sensitive Files Protection` y `# END WSHP Sensitive Files Protection` en el `.htaccess` raíz.
- `# BEGIN WSHP Upload PHP Protection` y `# END WSHP Upload PHP Protection` en `wp-content/uploads/.htaccess`.

### Web oficial y soporte

Para soporte, actualizaciones y más recursos de WordPress, visita **[meridianset.com](https://meridianset.com)**.

### Licencia

Este proyecto se distribuye bajo la licencia **GNU General Public License v2.0 or later (`GPL-2.0-or-later`)**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.

---

**Francesc Galimany** · [meridianset.com](https://meridianset.com) · 657 833 081
