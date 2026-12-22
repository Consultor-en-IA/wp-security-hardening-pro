=== WP Security Hardening Pro ===
Contributors: francescgaly
Tags: security, hardening, 2fa, login, firewall
Requires at least: 6.0
Tested up to: 6.8
Requires PHP: 7.4
Stable tag: 1.9.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Instalar, activar y olvidar: corta accesos maliciosos y protege login y subidas sin configurar nada. Lo delicado viene desactivado; lo técnico, en Avanzado.

== Description ==

* Cortafuegos temprano: corta escaneos de rutas sensibles (.env, .git, wp-config, copias .sql/.zip de backup, phpinfo, shells en uploads), inyecciones SQLi/XSS/LFI/traversal obvias en URL/query, escáneres conocidos (sqlmap, nikto, WPScan…), métodos HTTP anómalos, métodos XML-RPC de abuso, enumeración de usuarios y login con usuarios inexistentes/comunes.
* En instalaciones nuevas corta desde el primer día, petición a petición (403), SIN bloquear IP enteras por defecto: así un CDN/proxy no puede dejar la web cerrada a todos. Bloquear IP reincidentes es una única casilla opcional en la pantalla principal.
* Nunca actúa contra usuarios autenticados en wp-admin, la lista blanca de IP, cron ni WP-CLI; no inspecciona el cuerpo de formularios ni bloquea países/rangos.
* Registro protegido (honeypot, correos desechables, límite por IP) y comentarios con enlaces masivos a spam.

* Ruta personalizada de acceso y bloqueo de wp-login.php / wp-admin anónimo (opcional).
* Rate limiting de login por IP y por IP+usuario, bloqueo automático de IP reincidentes (opcional).
* 2FA TOTP con códigos de recuperación, secretos cifrados AES-256-GCM y límite de intentos.
* Cabeceras de seguridad, CSP Report-Only/Enforce y HSTS opcionales.
* Bloqueo de XML-RPC, enumeración de usuarios (REST, sitemap, oEmbed, autor) y Application Passwords en cuentas con 2FA.
* Endurecimiento de subidas, escáner heurístico de uploads (también código PHP disfrazado) y reglas .htaccess para uploads y archivos sensibles.
* Auditoría de eventos, alertas por correo con límite, integridad de archivos con línea base y escaneo diario.
* Proxies de confianza opcionales (IP/CIDR) para obtener la IP real tras CDN sin confiar en cabeceras falsificables.

No desactiva el editor PHP de WordPress. Las opciones agresivas vienen desactivadas por defecto.

== Changelog ==

= 1.9.0 =
* «Instalar y olvidar»: en instalaciones nuevas la protección viene activada y cortando accesos maliciosos sin tocar nada; sin auto-baneo de IP por defecto.
* Pantalla principal en lenguaje llano: «Protección activa», qué ha parado y sólo dos decisiones opcionales (bloquear IP reincidentes y añadir mi IP a la lista de confianza). Todo lo técnico pasa a la pestaña Avanzado y el diagnóstico queda plegado.
* Al actualizar desde 1.8.x se respetan tus ajustes: si estabas en «sólo registrar», sigue así hasta que pulses «Aplicar protección recomendada» en la pantalla principal. Nada se activa de golpe en silencio.
* Las opciones que pueden romper (ruta de login personalizada, 2FA forzado, CSP enforce, HSTS, bloquear XML-RPC/páginas de autor, identificador estricto, bloquear SVG/HTML, duración de sesión) siguen desactivadas por defecto.

= 1.8.2 =
* Regex WAF corregida: /pma-servicios/, /producto/pma-kit/, pma-logo.png, /adminer-guia/ y /phpmyadmin-tutorial/ ya no se cortan; /phpmyadmin/, /pma/ y /adminer.php siguen cortados.
* Permissions-Policy por defecto sin payment (no bloquea Apple Pay/Google Pay en iframes de Stripe/PayPal); migración automática si el valor guardado era el antiguo por defecto, texto de ayuda corregido.
* Escáner de uploads: shell.php.jpg se clasifica PELIGROSO inspeccionando su contenido (antes código muerto, sólo REVISAR); imágenes raster sólo leen cabecera mínima de 8 KB.
* Migración/esquema movidos a init -1000 (antes en carga directa, antes de pluggable.php y de los filtros wshp_client_ip/upload_dir); errores .htaccess auditados, no silenciados; sin doble create_tables/.htaccess al activar.
* Ruta personalizada: globales completas de wp-login.php ($errors, $user, $http_post, $reauth, $requested_redirect_to, $rp_key, $rp_login).
* block_author_pages independiente de block_user_enumeration.
* WAF inspecciona parámetros query tipo array (?a[]=UNION SELECT); comentarios eximen lista blanca; textos de throttle alineados a 5 minutos; sanitize resetea caché de IP.
* Multisite: desactivar en un subsitio no retira el .htaccess raíz compartido si otros sitios usan el plugin; desinstalador ejecuta operaciones globales una sola vez.

= 1.8.1 =
* CORRECCIÓN URGENTE de la 1.8.0: la variable $waf indefinida impedía crear la tabla de eventos del cortafuegos (errores SQL y reintentos horarios). Corregida y verificada.
* Retirado «Options -Indexes» de los .htaccess automáticos (podía dar Error 500 en hosting compartido); al actualizar se reescriben los bloques administrados y al desactivar se retiran.
* Cortafuegos seguro por defecto: «sólo registrar» activado y auto-baneo de IP desactivado, también en la migración desde 1.8.0 (una vez). Activa corte/baneo a mano tras verificar IP/proxy.
* Ninguna regla corta a usuarios autenticados en wp-admin (editores/autores con ?author=N). REST /wp/v2/users sin strike de baneo.
* Ruta personalizada de acceso en wp_loaded con globales de wp-login.php correctas y sin incluir el 404 del tema.
* Guarda class_exists: una copia duplicada en otra carpeta ya no provoca fatal. La carpeta conserva el slug histórico wp-security-hardening-pro-meridianset-1.3.4 para que WordPress reemplace la instalación existente.
* Permissions-Policy editable y permisiva con el propio sitio (payment/geolocation/camera/microphone=(self)).
* Subidas: logo.inc.png, captura.com.png y banner.pl.jpg ya no se rechazan; sólo extensión ejecutable real al final o doble extensión ejecutable.
* Registro: nombres como eliseo/museo/paseo ya no se rechazan; límite configurable (10/IP/hora) y sin strike de baneo.
* Páginas de autor, XML-RPC e identificador estricto de login: opciones seguras desactivadas por defecto con aviso.
* Cron exento de baneos, compatibilidad PHP 8.1-8.4 (casts preg_replace/preg_split/strrchr, fputcsv con escape) y rendimiento (cachés por petición, sin N+1 en Cortafuegos, INSERT por lotes en línea base).
* Desinstalador con soporte Multisite y limpieza de caché de transitorios.

= 1.8.0 =
* Cortafuegos de accesos maliciosos en init: rutas sensibles/shells, inyecciones en URL/query, escáneres, métodos anómalos, XML-RPC de abuso, enumeración y login con usuarios inexistentes.
* Contador por IP con bloqueo temporal automático (5 intentos/15 min → 1 h por defecto, editable) y modo «sólo registrar».
* Nueva tabla de eventos y pestaña Cortafuegos con últimos cortes y desbloqueo; retención configurable y limpieza diaria.
* Honeypot de registro, correos desechables, límite de registros por IP y comentarios con >3 enlaces a spam.
* Exenciones: administrador con sesión, lista blanca, IP privadas, cron y WP-CLI. Sin inspección de cuerpos de formulario.

= 1.7.0 =
* Límite de intentos 2FA por cuenta+IP (antes el código TOTP se podía probar sin freno con la contraseña).
* Corregido el bloqueo de cookies de autenticación sin 2FA (send_auth_cookies se evalúa antes que set_auth_cookie).
* Application Passwords desactivadas para cualquier cuenta con 2FA, no sólo administradores forzados.
* Activación de 2FA sólo por el propio usuario; el secreto pendiente ya no se muestra a terceros.
* Proxies de confianza (IP/CIDR) y rangos CIDR en la lista de IP excluidas.
* Escáner de uploads: detecta código PHP disfrazado con extensión inocente y SVG/HTML con script.
* Opción de bloquear subidas SVG/HTML (desactivada por defecto) y duración máxima de sesión admin (0 = WordPress).
* Cabeceras de seguridad también en wp-admin, COOP y X-Permitted-Cross-Domain-Policies; login sin caché.
* REST de usuarios restringido a quien puede editar entradas, no a cualquier sesión.
* Ventana de fuerza bruta fija (ya no se renueva con cada fallo), bloqueo manual permanente no degradable.
* Modal de sesión caducada compatible con la ruta oculta; diagnóstico ampliado; desinstalador limpio.

= 1.6.0 =
* Escáner de uploads con tres estados y bloqueo automático de IP refinado.
