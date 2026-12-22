<?php
/**
 * Plugin Name: WP Security Hardening Pro
 * Description: Instalar, activar y olvidar: corta accesos maliciosos, protege el login y las subidas sin que tengas que configurar nada. Las opciones delicadas vienen desactivadas y lo técnico está en Avanzado.
 * Version: 1.9.0
 * Author: Francesc Galimany
 * Author URI: https://meridianset.com
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Text Domain: wshp-meridianset
 * License: GPLv2 or later
 */

if (!defined('ABSPATH')) {
    exit;
}

if (class_exists('WSHP_Meridianset_134', false)) {
    // Otra copia del plugin ya está cargada (p. ej. carpeta duplicada al subir el ZIP):
    // no declarar la clase dos veces (fatal) y avisar en el admin. La copia activa sigue mandando.
    if (!defined('WSHP_DUPLICATE_COPY_NOTICE')) {
        define('WSHP_DUPLICATE_COPY_NOTICE', true);
        add_action('admin_notices', function () {
            if (current_user_can('activate_plugins')) {
                echo '<div class="notice notice-error"><p><strong>WP Security Hardening Pro:</strong> hay dos copias del plugin en carpetas distintas. Deja sólo una (la carpeta wp-security-hardening-pro-meridianset-1.3.4, slug histórico) y borra la otra; la copia duplicada está inactiva para evitar un error fatal.</p></div>';
            }
        });
    }
} else {

final class WSHP_Meridianset_134 {
    const VERSION = '1.9.0';
    const OPTION = 'wshp_meridianset_settings';
    const BASELINE_OPTION = 'wshp_integrity_baseline_ready';
    const FINDINGS_OPTION = 'wshp_integrity_last_findings';
    const UPLOADS_REPORT_OPTION = 'wshp_uploads_last_security_scan';
    const UPLOADS_SCAN_LOCK = 'wshp_uploads_scan_running';
    const AUTO_BLOCK_WINDOW_KEY = 'wshp_probe_';
    const LAST_SCAN_OPTION = 'wshp_integrity_last_scan';
    const CRON_HOOK = 'wshp_daily_security_maintenance';
    const HTACCESS_MARKER = 'WSHP Upload PHP Protection';
    const ROOT_HTACCESS_MARKER = 'WSHP Sensitive Files Protection';
    const DB_VERSION_OPTION = 'wshp_meridianset_db_version';

    private static $instance = null;
    private $two_factor_verified_user_id = 0;
    private $block_next_auth_cookie = false;
    private $login_slug_conflict_cache = array();
    private $integrity_read_errors = 0;
    private $settings_cache = null;
    private $client_ip_cache = null;
    private $ip_allowed_cache = array();
    private $bootstrap_done = false;
    private $tables_created_this_request = false;
    private $htaccess_applied_this_request = false;

    public static function instance() {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct() {
        // NO migrar/actualizar esquema en la carga directa del archivo: aún no
        // existen pluggable.php ni los filtros de otros plugins (wshp_client_ip,
        // upload_dir). Se hace en init -1000, antes del WAF (-998) y de los
        // baneos (-999), con WordPress ya inicializado.
        add_action('init', array($this, 'bootstrap_upgrade'), -1000);
        add_action('init', array($this, 'enforce_ip_bans'), -999);
        add_action('init', array($this, 'waf_guard'), -998);
        add_action('wp_loaded', array($this, 'custom_access_router'), 0);
        add_action('init', array($this, 'security_init'), 1);
        add_filter('site_url', array($this, 'rewrite_login_site_url'), 10, 4);
        add_filter('network_site_url', array($this, 'rewrite_login_network_site_url'), 10, 3);
        add_filter('login_url', array($this, 'rewrite_login_url'), 10, 3);
        add_filter('logout_url', array($this, 'rewrite_simple_login_url'), 10, 2);
        add_filter('lostpassword_url', array($this, 'rewrite_simple_login_url'), 10, 2);
        add_filter('register_url', array($this, 'rewrite_register_url'), 10, 1);
        add_filter('wp_redirect', array($this, 'rewrite_login_redirect'), 10, 2);
        add_action('send_headers', array($this, 'send_security_headers'), 1);
        add_action('login_init', array($this, 'send_security_headers'), 1);
        add_action('login_init', 'nocache_headers', 2);
        add_action('admin_init', array($this, 'send_admin_security_headers'), 1);
        add_filter('wp_headers', array($this, 'filter_wp_headers'), 20);

        add_filter('xmlrpc_enabled', array($this, 'xmlrpc_enabled'));
        add_filter('xmlrpc_methods', array($this, 'filter_xmlrpc_methods'));
        add_filter('wp_xmlrpc_server_class', array($this, 'block_xmlrpc_server'));

        add_filter('rest_endpoints', array($this, 'filter_rest_user_endpoints'));
        add_filter('rest_pre_dispatch', array($this, 'guard_rest_user_routes'), 10, 3);
        add_filter('wp_sitemaps_add_provider', array($this, 'filter_sitemap_provider'), 10, 2);
        add_filter('oembed_response_data', array($this, 'filter_oembed_author_data'), 99, 4);
        add_filter('author_link', array($this, 'filter_author_link'), 99, 3);
        add_action('template_redirect', array($this, 'block_author_enumeration'), 0);

        add_filter('wp_check_filetype_and_ext', array($this, 'harden_filetype'), 20, 5);
        add_filter('wp_handle_upload_prefilter', array($this, 'upload_prefilter'));

        add_filter('login_errors', array($this, 'generic_login_error'));
        add_filter('authenticate', array($this, 'waf_bad_login_user_guard'), 4, 3);
        add_filter('authenticate', array($this, 'bruteforce_guard'), 5, 3);
        add_filter('authenticate', array($this, 'strict_login_identifier_guard'), PHP_INT_MAX - 1, 3);
        add_filter('authenticate', array($this, 'totp_authentication_guard'), PHP_INT_MAX, 3);
        add_action('wp_login_failed', array($this, 'record_failed_login'), 10, 2);
        add_action('wp_login', array($this, 'record_successful_login'), 10, 2);
        add_action('login_form', array($this, 'render_totp_login_field'));
        add_action('set_auth_cookie', array($this, 'observe_auth_cookie_issuance'), PHP_INT_MAX, 6);
        add_filter('send_auth_cookies', array($this, 'guard_auth_cookie_issuance'), PHP_INT_MAX, 6);

        add_filter('wp_is_application_passwords_available', array($this, 'application_passwords_available'));
        add_filter('wp_is_application_passwords_available_for_user', array($this, 'application_passwords_for_user'), 10, 2);

        add_action('user_register', array($this, 'audit_user_register'));
        add_action('delete_user', array($this, 'audit_delete_user'));
        add_action('set_user_role', array($this, 'audit_set_user_role'), 10, 3);
        add_action('set_user_role', array($this, 'enforce_admin_role_session_policy'), 20, 3);
        add_action('activated_plugin', array($this, 'audit_plugin_activated'), 10, 2);
        add_action('deactivated_plugin', array($this, 'audit_plugin_deactivated'), 10, 2);
        add_action('switch_theme', array($this, 'audit_theme_switch'), 10, 3);
        add_action('upgrader_process_complete', array($this, 'audit_upgrade'), 10, 2);
        add_action('updated_option', array($this, 'audit_critical_option'), 10, 3);
        add_action('password_reset', array($this, 'audit_password_reset'), 10, 2);
        add_action('profile_update', array($this, 'audit_profile_update'), 10, 2);
        add_filter('auth_cookie_expiration', array($this, 'admin_session_expiration'), 10, 3);

        add_action('show_user_profile', array($this, 'render_2fa_profile'));
        add_action('edit_user_profile', array($this, 'render_2fa_profile'));
        add_action('personal_options_update', array($this, 'save_2fa_profile'));
        add_action('edit_user_profile_update', array($this, 'save_2fa_profile'));
        add_action('user_profile_update_errors', array($this, 'guard_admin_role_2fa'), 99, 3);

        add_action('admin_notices', array($this, 'render_2fa_admin_notice'));
        add_action('admin_menu', array($this, 'admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('admin_post_wshp_integrity_baseline', array($this, 'handle_integrity_baseline'));
        add_action('admin_post_wshp_integrity_scan', array($this, 'handle_integrity_scan'));
        add_action('admin_post_wshp_uploads_scan', array($this, 'handle_uploads_scan'));
        add_action('admin_post_wshp_ip_block', array($this, 'handle_ip_block'));
        add_action('admin_post_wshp_ip_unblock', array($this, 'handle_ip_unblock'));
        add_action('admin_post_wshp_uploads_export', array($this, 'handle_uploads_export'));
        add_action('admin_post_wshp_apply_upload_protection', array($this, 'handle_upload_protection'));
        add_action('admin_post_wshp_clear_audit', array($this, 'handle_clear_audit'));
        add_action('admin_post_wshp_clear_waf', array($this, 'handle_clear_waf'));
        add_action('register_form', array($this, 'render_registration_honeypot'));
        add_filter('registration_errors', array($this, 'guard_registration'), 20, 3);
        add_filter('preprocess_comment', array($this, 'guard_comment_spam'), 20);
        add_action('admin_post_wshp_test_alert', array($this, 'handle_test_alert'));
        add_action('admin_post_wshp_apply_recommended', array($this, 'handle_apply_recommended'));
        add_action('admin_post_wshp_simple_auto_ban', array($this, 'handle_simple_auto_ban'));
        add_action('admin_post_wshp_allow_my_ip', array($this, 'handle_allow_my_ip'));

        add_action(self::CRON_HOOK, array($this, 'daily_maintenance'));
        add_action('admin_init', array($this, 'ensure_maintenance_scheduled'), 20);
    }

    /** Migración de ajustes + esquema, una sola vez por petición (init -1000 o activación). */
    public function bootstrap_upgrade() {
        if ($this->bootstrap_done) {
            return;
        }
        $this->bootstrap_done = true;
        $this->maybe_migrate_settings();
        $this->maybe_upgrade_schema();
    }

    public static function activate() {
        $self = self::instance();
        // En activación plugins_loaded/init ya pasaron para este archivo:
        // ejecutar la migración aquí (pluggable.php ya está cargado en admin).
        $self->bootstrap_upgrade();
        // Sin doble create_tables(): sólo si la migración no las creó y el
        // esquema no está completo (p. ej. reactivación con tablas borradas).
        if (!$self->tables_created_this_request && !$self->integrity_schema_is_current()) {
            $self->create_tables();
            if ($self->integrity_schema_is_current()) {
                update_option(self::DB_VERSION_OPTION, self::VERSION, true);
            }
        }
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK);
        }
        $settings = $self->settings();
        $settings_changed = false;
        // Sin doble escritura .htaccess si la migración ya los reescribió.
        if (!$self->htaccess_applied_this_request && $self->get_setting('protect_uploads_php')) {
            $result = $self->apply_upload_php_protection();
            if (is_wp_error($result)) {
                $settings['protect_uploads_php'] = 0;
                $settings_changed = true;
                $self->audit('uploads_protection_unavailable', $result->get_error_message());
            }
        }
        if (!$self->htaccess_applied_this_request && $self->get_setting('protect_sensitive_files')) {
            $result = $self->apply_sensitive_files_protection();
            if (is_wp_error($result)) {
                $settings['protect_sensitive_files'] = 0;
                $settings_changed = true;
                $self->audit('sensitive_protection_unavailable', $result->get_error_message());
            }
        }
        if ($settings_changed) {
            update_option(self::OPTION, $settings, true);
            $self->settings_cache = $settings;
            $self->ip_allowed_cache = array();
            $self->client_ip_cache = null;
        }
        $self->audit('plugin_activated', 'WP Security Hardening Pro ' . self::VERSION . ' activado');
    }

    public function ensure_maintenance_scheduled() {
        if (!wp_next_scheduled(self::CRON_HOOK)) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', self::CRON_HOOK);
        }
    }

    public static function deactivate($network_wide = false) {
        wp_clear_scheduled_hook(self::CRON_HOOK);
        // Retirar los bloques .htaccess administrados: desactivar desde el panel
        // debe revertir también un posible 500/403 de .htaccess. OJO: renombrar
        // la carpeta por FTP NO dispara este hook; ver LEEME para limpieza manual.
        $self = self::instance();
        $upload = wp_upload_dir(null, false);
        if (empty($upload['error']) && !empty($upload['basedir'])) {
            $self->remove_managed_htaccess_rules(trailingslashit($upload['basedir']) . '.htaccess', self::HTACCESS_MARKER);
        }
        // Multisite: el .htaccess raíz es compartido. Si el plugin sigue activo
        // en otros subsitios (y no es desactivación de red), no retirar su bloque.
        if (!$network_wide && is_multisite() && $self->active_on_other_sites()) {
            return;
        }
        $self->remove_managed_htaccess_rules(ABSPATH . '.htaccess', self::ROOT_HTACCESS_MARKER);
    }

    private function active_on_other_sites() {
        if (!function_exists('is_plugin_active')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        $basename = plugin_basename(__FILE__);
        if (is_plugin_active_for_network($basename)) {
            return true;
        }
        $current = get_current_blog_id();
        foreach ((array) get_sites(array('fields' => 'ids', 'number' => 0)) as $blog_id) {
            if ((int) $blog_id === (int) $current) {
                continue;
            }
            switch_to_blog((int) $blog_id);
            $active = is_plugin_active($basename);
            restore_current_blog();
            if ($active) {
                return true;
            }
        }
        return false;
    }

    private function defaults() {
        return array(
            'security_headers'          => 1,
            'custom_login_enabled'      => 0,
            'custom_login_slug'         => 'acceso-seguro',
            'block_xmlrpc'              => 0,
            'block_user_enumeration'    => 1,
            'harden_uploads'            => 1,
            'protect_uploads_php'       => 1,
            'protect_sensitive_files'   => 1,
            'bruteforce_enabled'        => 1,
            'bf_pair_attempts'          => 5,
            'bf_user_attempts'          => 10,
            'bf_ip_attempts'            => 20,
            'bf_window'                 => 900,
            'bf_lockout'                => 1800,
            'audit_enabled'             => 1,
            'audit_retention_days'      => 90,
            'integrity_enabled'         => 1,
            'csp_mode'                  => 'report-only',
            'csp_policy'                => "default-src 'self' https: data: blob:; script-src 'self' 'unsafe-inline' 'unsafe-eval' https: blob:; style-src 'self' 'unsafe-inline' https:; img-src 'self' https: data: blob:; font-src 'self' https: data:; connect-src 'self' https: wss:; media-src 'self' https: blob:; frame-src 'self' https:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self' https:; frame-ancestors 'self'",
            'hsts_enabled'              => 0,
            'hsts_max_age'              => 31536000,
            'hsts_include_subdomains'   => 0,
            'disable_app_passwords'     => 0,
            'two_factor_enabled'        => 1,
            'enforce_admin_2fa'         => 0,
            'email_alerts_enabled'      => 0,
            'security_alert_email'      => '',
            'auto_ip_block_enabled'      => 0,
            'probe_threshold'            => 3,
            'probe_window'               => 900,
            'probe_lockout'              => 3600,
            'ip_allowlist'              => '',
            'trusted_proxies'           => '',
            'block_svg_html_uploads'    => 0,
            'admin_session_hours'       => 0,
            'totp_max_attempts'         => 5,
            'totp_lockout'              => 900,
            'waf_enabled'               => 1,
            'waf_log_only'              => 0,
            'waf_block_sensitive'       => 1,
            'waf_block_injection'       => 1,
            'waf_block_scanners'        => 1,
            'waf_block_methods'         => 1,
            'waf_block_enumeration'     => 1,
            'waf_block_bad_login_users' => 1,
            'waf_guard_registration'    => 1,
            'waf_guard_comments'        => 1,
            'waf_auto_ban'              => 0,
            'waf_threshold'             => 5,
            'waf_window'                => 900,
            'waf_lockout'               => 3600,
            'waf_log_retention_days'    => 30,
            'block_author_pages'        => 0,
            'strict_login_identifier'   => 0,
            'registration_limit_per_hour' => 10,
            'permissions_policy'        => 'camera=(self), microphone=(self), geolocation=(self), usb=(), browsing-topics=()',
            'waf_defaults_181_reviewed' => 0,
            'permissions_policy_182_reviewed' => 0,
            'preset_190_reviewed'       => 0,
        );
    }

    private function maybe_migrate_settings() {
        $current = get_option(self::OPTION, null);
        if (is_array($current)) {
            // Migración segura 1.8.1 (una sola vez): la 1.8.0 dejaba el WAF cortando
            // y baneando IP por defecto. Se pasa a «sólo registrar» sin auto-baneo
            // hasta que el administrador verifique IP/proxy y lo reactive a mano.
            // Es el sentido seguro; nunca se activa corte/baneo en silencio.
            $changed = false;
            if (empty($current['waf_defaults_181_reviewed'])) {
                $current['waf_log_only'] = 1;
                $current['waf_auto_ban'] = 0;
                $current['waf_defaults_181_reviewed'] = 1;
                $changed = true;
            }
            // 1.8.2: payment=(self) bloqueaba Apple Pay/Google Pay dentro de
            // iframes cross-origin (Stripe Elements/PayPal). Si el valor guardado
            // es exactamente el antiguo por defecto, se retira payment; un valor
            // personalizado por el administrador se respeta tal cual.
            if (empty($current['permissions_policy_182_reviewed'])) {
                if (isset($current['permissions_policy'])
                    && trim((string) $current['permissions_policy']) === 'camera=(self), microphone=(self), geolocation=(self), payment=(self), usb=(), browsing-topics=()') {
                    $current['permissions_policy'] = $this->defaults()['permissions_policy'];
                }
                $current['permissions_policy_182_reviewed'] = 1;
                $changed = true;
            }
            if ($changed) {
                update_option(self::OPTION, $current, true);
                $this->settings_cache = null;
            }
            return;
        }

        $defaults = $this->defaults();
        $legacy_keys = array('wshp_settings', 'wpsh_settings', 'wp_security_hardening_pro_settings');
        foreach ($legacy_keys as $key) {
            $legacy = get_option($key, null);
            if (is_array($legacy)) {
                foreach ($defaults as $name => $value) {
                    if (array_key_exists($name, $legacy)) {
                        $defaults[$name] = $legacy[$name];
                    }
                }
                break;
            }
        }
        if ($current === null) {
            $defaults['waf_defaults_181_reviewed'] = 1;
            $defaults['permissions_policy_182_reviewed'] = 1;
            $defaults['preset_190_reviewed'] = 1;
            add_option(self::OPTION, $defaults, '', true);
        } else {
            // Valor corrupto/no array: sustituirlo por ajustes seguros sin tocar nada más.
            $defaults['waf_defaults_181_reviewed'] = 1;
            $defaults['permissions_policy_182_reviewed'] = 1;
            $defaults['preset_190_reviewed'] = 1;
            update_option(self::OPTION, $defaults, true);
        }
    }

    private function settings() {
        if ($this->settings_cache === null) {
            $this->settings_cache = wp_parse_args((array) get_option(self::OPTION, array()), $this->defaults());
        }
        return $this->settings_cache;
    }

    private function get_setting($key) {
        $settings = $this->settings();
        return isset($settings[$key]) ? $settings[$key] : null;
    }

    public function register_settings() {
        register_setting('wshp_meridianset_group', self::OPTION, array('type' => 'array', 'sanitize_callback' => array($this, 'sanitize_settings'), 'default' => $this->defaults(), 'capability' => 'manage_options', 'show_in_rest' => false));
    }

    public function sanitize_settings($input) {
        $input = is_array($input) ? $input : array();
        $old = $this->settings();
        $out = $this->defaults();
        $checkboxes = array(
            'security_headers', 'custom_login_enabled', 'block_xmlrpc', 'block_user_enumeration', 'harden_uploads',
            'protect_uploads_php', 'protect_sensitive_files', 'bruteforce_enabled', 'audit_enabled', 'integrity_enabled',
            'hsts_enabled', 'hsts_include_subdomains', 'disable_app_passwords', 'two_factor_enabled', 'enforce_admin_2fa', 'email_alerts_enabled', 'auto_ip_block_enabled', 'block_svg_html_uploads',
            'waf_enabled', 'waf_log_only', 'waf_block_sensitive', 'waf_block_injection', 'waf_block_scanners',
            'waf_block_methods', 'waf_block_enumeration', 'waf_block_bad_login_users', 'waf_guard_registration',
            'waf_guard_comments', 'waf_auto_ban', 'block_author_pages', 'strict_login_identifier'
        );
        foreach ($checkboxes as $key) {
            $out[$key] = !empty($input[$key]) ? 1 : 0;
        }

        $old_slug = isset($old['custom_login_slug']) ? $this->sanitize_login_slug($old['custom_login_slug']) : '';
        $requested_slug = isset($input['custom_login_slug']) && is_scalar($input['custom_login_slug']) ? $this->sanitize_login_slug(wp_unslash((string) $input['custom_login_slug'])) : '';
        if ($requested_slug === '' || $this->is_reserved_login_slug($requested_slug) || $this->login_slug_conflicts($requested_slug)) {
            $fallback = $old_slug;
            if ($fallback === '' || $this->is_reserved_login_slug($fallback) || $this->login_slug_conflicts($fallback)) {
                $fallback = $this->defaults()['custom_login_slug'];
            }
            if ($this->is_reserved_login_slug($fallback) || $this->login_slug_conflicts($fallback)) {
                $out['custom_login_enabled'] = 0;
                $requested_slug = $fallback;
                add_settings_error(self::OPTION, 'wshp_bad_login_slug', 'La ruta personalizada entra en conflicto y no existe una alternativa segura. Se ha desactivado la ocultación del login para evitar un bloqueo administrativo.', 'error');
            } else {
                $requested_slug = $fallback;
                add_settings_error(self::OPTION, 'wshp_bad_login_slug', 'La ruta personalizada no es válida, está reservada o entra en conflicto. Se ha usado una ruta segura anterior/por defecto.', 'error');
            }
        }
        $out['custom_login_slug'] = $requested_slug;

        $recipient = isset($input['security_alert_email']) && is_scalar($input['security_alert_email'])
            ? sanitize_email(wp_unslash((string) $input['security_alert_email'])) : '';
        $out['security_alert_email'] = is_email($recipient) ? $recipient : '';
        if ($out['email_alerts_enabled'] && $out['security_alert_email'] === '' && !is_email(get_option('admin_email'))) {
            $out['email_alerts_enabled'] = 0;
            add_settings_error(self::OPTION, 'wshp_alert_email_invalid', 'No hay un correo válido para enviar avisos de seguridad.', 'error');
        }

        $out['probe_threshold'] = $this->bounded_int($input, 'probe_threshold', 2, 15, 3);
        $out['probe_window'] = $this->bounded_int($input, 'probe_window', 60, 86400, 900);
        $out['probe_lockout'] = $this->bounded_int($input, 'probe_lockout', 300, 604800, 3600);
        $raw_allowlist = isset($input['ip_allowlist']) && is_scalar($input['ip_allowlist'])
            ? wp_unslash((string) $input['ip_allowlist']) : '';
        $out['ip_allowlist'] = $this->clean_ip_allowlist($raw_allowlist);
        $raw_proxies = isset($input['trusted_proxies']) && is_scalar($input['trusted_proxies'])
            ? wp_unslash((string) $input['trusted_proxies']) : '';
        $out['trusted_proxies'] = $this->clean_ip_allowlist($raw_proxies);
        $out['admin_session_hours'] = $this->bounded_int($input, 'admin_session_hours', 0, 168, 0);
        $out['totp_max_attempts'] = $this->bounded_int($input, 'totp_max_attempts', 3, 10, 5);
        $out['totp_lockout'] = $this->bounded_int($input, 'totp_lockout', 300, 86400, 900);
        $out['waf_threshold'] = $this->bounded_int($input, 'waf_threshold', 2, 50, 5);
        $out['waf_window'] = $this->bounded_int($input, 'waf_window', 60, 86400, 900);
        $out['waf_lockout'] = $this->bounded_int($input, 'waf_lockout', 300, 604800, 3600);
        $out['waf_log_retention_days'] = $this->bounded_int($input, 'waf_log_retention_days', 1, 365, 30);
        $out['registration_limit_per_hour'] = $this->bounded_int($input, 'registration_limit_per_hour', 0, 200, 10);
        $out['waf_defaults_181_reviewed'] = 1;
        $out['permissions_policy_182_reviewed'] = 1;
        $out['preset_190_reviewed'] = 1;
        $pp = isset($input['permissions_policy']) && is_scalar($input['permissions_policy']) ? trim(wp_unslash((string) $input['permissions_policy'])) : $this->defaults()['permissions_policy'];
        $out['permissions_policy'] = substr((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $pp), 0, 500);
        $out['bf_pair_attempts'] = $this->bounded_int($input, 'bf_pair_attempts', 3, 20, 5);
        $out['bf_user_attempts'] = $this->bounded_int($input, 'bf_user_attempts', 5, 50, 10);
        $out['bf_ip_attempts'] = $this->bounded_int($input, 'bf_ip_attempts', 10, 200, 20);
        $out['bf_window'] = $this->bounded_int($input, 'bf_window', 60, 86400, 900);
        $out['bf_lockout'] = $this->bounded_int($input, 'bf_lockout', 60, 604800, 1800);
        $out['audit_retention_days'] = $this->bounded_int($input, 'audit_retention_days', 7, 365, 90);
        $out['hsts_max_age'] = $this->bounded_int($input, 'hsts_max_age', 300, 63072000, 31536000);

        $mode = isset($input['csp_mode']) && is_scalar($input['csp_mode']) ? sanitize_key((string) $input['csp_mode']) : 'report-only';
        $out['csp_mode'] = in_array($mode, array('off', 'report-only', 'enforce'), true) ? $mode : 'report-only';
        $policy = isset($input['csp_policy']) && is_scalar($input['csp_policy']) ? trim(wp_unslash((string) $input['csp_policy'])) : $this->defaults()['csp_policy'];
        $out['csp_policy'] = substr((string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', (string) $policy), 0, 6000);

        if (!$out['two_factor_enabled']) {
            $out['enforce_admin_2fa'] = 0;
        } elseif ($out['enforce_admin_2fa'] && !$this->all_administrators_have_2fa()) {
            $out['enforce_admin_2fa'] = 0;
            add_settings_error(self::OPTION, 'wshp_2fa_not_ready', 'No se puede forzar 2FA: todavía hay administradores sin 2FA configurado.', 'error');
        }

        if ($out['enforce_admin_2fa'] && empty($old['enforce_admin_2fa'])) {
            $this->revoke_admin_sessions_except_current();
            $this->audit('admin_2fa_enforcement_enabled', 'Se activó 2FA obligatorio para administradores y se revocaron las demás sesiones administrativas');
        }

        if ($out['protect_uploads_php'] && empty($old['protect_uploads_php'])) {
            $result = $this->apply_upload_php_protection();
            if (is_wp_error($result)) {
                add_settings_error(self::OPTION, 'wshp_upload_rule_error', $result->get_error_message(), 'error');
                $out['protect_uploads_php'] = 0;
            }
        } elseif (!$out['protect_uploads_php'] && !empty($old['protect_uploads_php'])) {
            $upload = wp_upload_dir();
            if (!empty($upload['error']) || empty($upload['basedir'])) {
                add_settings_error(self::OPTION, 'wshp_upload_rule_remove_error', 'No se ha podido localizar uploads para retirar la regla administrada.', 'error');
                $out['protect_uploads_php'] = 1;
            } else {
                $result = $this->remove_managed_htaccess_rules(trailingslashit($upload['basedir']) . '.htaccess', self::HTACCESS_MARKER);
                if (is_wp_error($result)) {
                    add_settings_error(self::OPTION, 'wshp_upload_rule_remove_error', $result->get_error_message(), 'error');
                    $out['protect_uploads_php'] = 1;
                }
            }
        }
        if ($out['protect_sensitive_files'] && empty($old['protect_sensitive_files'])) {
            $result = $this->apply_sensitive_files_protection();
            if (is_wp_error($result)) {
                add_settings_error(self::OPTION, 'wshp_sensitive_rule_error', $result->get_error_message(), 'error');
                $out['protect_sensitive_files'] = 0;
            }
        } elseif (!$out['protect_sensitive_files'] && !empty($old['protect_sensitive_files'])) {
            $result = $this->remove_managed_htaccess_rules(ABSPATH . '.htaccess', self::ROOT_HTACCESS_MARKER);
            if (is_wp_error($result)) {
                add_settings_error(self::OPTION, 'wshp_sensitive_rule_remove_error', $result->get_error_message(), 'error');
                $out['protect_sensitive_files'] = 1;
            }
        }

        $this->audit('security_settings_changed', 'Configuración de seguridad actualizada');
        $this->settings_cache = $out;
        $this->ip_allowed_cache = array();
        $this->client_ip_cache = null;
        return $out;
    }

    private function sanitize_login_slug($slug) {
        $slug = trim((string) $slug);
        $slug = trim($slug, "/\\ \t\n\r\0\x0B");
        $slug = sanitize_title($slug);
        return substr($slug, 0, 80);
    }

    private function is_reserved_login_slug($slug) {
        $reserved = array(
            'wp-admin', 'wp-login', 'wp-login-php', 'wp-json', 'wp-content', 'wp-includes',
            'xmlrpc-php', 'admin', 'administrator', 'login', 'dashboard', 'feed', 'robots-txt'
        );
        return in_array($slug, $reserved, true);
    }

    private function login_slug_conflicts($slug) {
        $slug = $this->sanitize_login_slug($slug);
        if ($slug === '') {
            return true;
        }
        if (array_key_exists($slug, $this->login_slug_conflict_cache)) {
            return $this->login_slug_conflict_cache[$slug];
        }
        $conflict = is_dir(ABSPATH . $slug) || is_file(ABSPATH . $slug);
        if (!$conflict) {
            $public_types = get_post_types(array('public' => true), 'names');
            $post = get_page_by_path($slug, OBJECT, $public_types ? array_values($public_types) : array('page'));
            $conflict = $post instanceof WP_Post;
        }
        $this->login_slug_conflict_cache[$slug] = (bool) $conflict;
        return (bool) $conflict;
    }

    private function custom_login_enabled() {
        if (!(bool) $this->get_setting('custom_login_enabled')) {
            return false;
        }
        $slug = $this->custom_login_slug();
        // Ante un conflicto posterior (página/directorio creado después), fallar abierto:
        // mantener wp-login.php accesible es preferible a bloquear al administrador fuera del sitio.
        return $slug !== '' && !$this->login_slug_conflicts($slug);
    }

    private function custom_login_slug() {
        $slug = $this->sanitize_login_slug($this->get_setting('custom_login_slug'));
        if ($slug === '' || $this->is_reserved_login_slug($slug)) {
            return 'acceso-seguro';
        }
        return $slug;
    }

    private function custom_login_url($query = '') {
        $url = home_url('/' . $this->custom_login_slug() . '/');
        if (is_ssl() || (function_exists('force_ssl_admin') && force_ssl_admin())) {
            $url = set_url_scheme($url, 'https');
        }
        if ($query !== '') {
            $query = ltrim((string) $query, '?');
            if ($query !== '') {
                $url .= '?' . $query;
            }
        }
        return $url;
    }

    private function request_relative_path() {
        $request_path = isset($_SERVER['REQUEST_URI']) ? (string) wp_parse_url(wp_unslash($_SERVER['REQUEST_URI']), PHP_URL_PATH) : '/';
        $request_path = str_replace('\\', '/', rawurldecode($request_path));
        $home_path = str_replace('\\', '/', rawurldecode((string) wp_parse_url(home_url('/'), PHP_URL_PATH)));
        $home_prefix = rtrim($home_path, '/');
        if ($home_prefix !== '' && ($request_path === $home_prefix || strpos($request_path, $home_prefix . '/') === 0)) {
            $request_path = substr($request_path, strlen($home_prefix));
        }
        return trim($request_path, '/');
    }

    private function is_direct_wp_login_request() {
        $path = isset($_SERVER['REQUEST_URI']) ? (string) wp_parse_url(wp_unslash($_SERVER['REQUEST_URI']), PHP_URL_PATH) : '';
        $path = str_replace('\\', '/', rawurldecode($path));
        // Bloquea también PATH_INFO, p. ej. /wp-login.php/cualquier-cosa.
        return (bool) preg_match('~(?:^|/)wp-login\.php(?:/|$)~i', $path);
    }

    private function is_blocked_admin_entry($relative_path) {
        $relative_path = trim((string) $relative_path, '/');
        $check_path = strtolower($relative_path);
        if ($check_path === 'wp-admin') {
            return true;
        }
        if (strpos($check_path, 'wp-admin/') !== 0) {
            return false;
        }

        // Endpoints que WordPress/plugins pueden necesitar desde el frontend sin sesión.
        $allowed = array(
            'wp-admin/admin-ajax.php',
            'wp-admin/admin-post.php',
            'wp-admin/load-styles.php',
            'wp-admin/load-scripts.php'
        );
        if (in_array($check_path, $allowed, true)) {
            return false;
        }

        // Recursos estáticos del propio administrador. No revelan la ruta privada de login.
        foreach (array('wp-admin/css/', 'wp-admin/js/', 'wp-admin/images/') as $prefix) {
            if (strpos($check_path, $prefix) === 0) {
                return false;
            }
        }

        // Bloquear cualquier otra entrada anónima a wp-admin, incluidas /network/ y /user/.
        return true;
    }

    private function render_hidden_access_response() {
        $this->send_security_headers();
        status_header(404);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow, noarchive', true);
        // Sin include de 404.php del tema: en este punto WP_Query/tema pueden no
        // estar inicializados (p. ej. wp-admin) y renderizarlo puede dar fatal.
        wp_die('Página no encontrada.', '404', array('response' => 404));
    }

    public function custom_access_router() {
        if (!$this->custom_login_enabled()) {
            return;
        }

        $relative = $this->request_relative_path();
        $slug = $this->custom_login_slug();

        if ($relative === $slug) {
            // No cortocircuitar un POST de login aunque ya exista una cookie válida.
            // De lo contrario, un formulario abierto con una sesión previa puede parecer
            // que acepta cualquier usuario/email porque las credenciales nunca se procesan.
            $request_method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
            $action = $this->current_login_action();
            $is_plain_login = ($action === '' || $action === 'login');
            $is_login_post = $request_method === 'POST' && $is_plain_login;

            // Sólo una visita normal al formulario de login redirige al panel si ya hay sesión.
            // Acciones como logout, lostpassword, rp/resetpass o confirm_admin_email deben llegar a wp-login.php.
            if (is_user_logged_in() && !$is_login_post && $is_plain_login) {
                wp_safe_redirect(admin_url());
                exit;
            }

            if (is_user_logged_in() && $is_login_post) {
                $this->audit('login_reauth_attempt', 'Se procesó un POST de login existiendo una sesión autenticada');
            }

            // wp-login.php espera ámbito global: declarar sus variables antes del require.
            global $pagenow, $error, $errors, $action, $user_login, $user, $http_post, $reauth, $requested_redirect_to, $rp_key, $rp_login, $interim_login, $customize_login, $auth_secure_cookie, $rememberme, $user_email, $redirect_to, $login_title, $login_header_url, $login_header_title;
            $pagenow = 'wp-login.php';
            if (!defined('WSHP_CUSTOM_LOGIN_REQUEST')) {
                define('WSHP_CUSTOM_LOGIN_REQUEST', true);
            }
            require ABSPATH . 'wp-login.php';
            exit;
        }

        if ($this->is_direct_wp_login_request()) {
            // Modal de sesión caducada del admin: sólo si ya hubo sesión (cookie presente).
            if (isset($_GET['interim-login']) && defined('LOGGED_IN_COOKIE') && !empty($_COOKIE[LOGGED_IN_COOKIE])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
                return;
            }
            $this->record_malicious_probe('hidden_login_probe');
            $this->audit('hidden_login_probe', 'Acceso directo bloqueado a wp-login.php');
            $this->render_hidden_access_response();
        }

        if (!is_user_logged_in() && $this->is_blocked_admin_entry($relative)) {
            $this->record_malicious_probe('hidden_admin_probe');
            $this->audit('hidden_admin_probe', 'Acceso anónimo bloqueado a wp-admin');
            $this->render_hidden_access_response();
        }
    }

    private function rewrite_wp_login_target($url) {
        if (!$this->custom_login_enabled() || !is_string($url) || $url === '') {
            return $url;
        }

        $parts = wp_parse_url($url);
        if (!is_array($parts) || empty($parts['path']) || !preg_match('~(?:^|/)wp-login\\.php$~i', rtrim($parts['path'], '/'))) {
            return $url;
        }
        $home_host = (string) wp_parse_url(home_url('/'), PHP_URL_HOST);
        if (!empty($parts['host']) && $home_host !== '' && strcasecmp((string) $parts['host'], $home_host) !== 0) {
            return $url;
        }

        $target = $this->custom_login_url(isset($parts['query']) ? $parts['query'] : '');
        if (!empty($parts['fragment'])) {
            $target .= '#' . rawurlencode($parts['fragment']);
        }
        return $target;
    }

    public function rewrite_login_site_url($url, $path, $scheme, $blog_id) {
        return $this->rewrite_wp_login_target($url);
    }

    public function rewrite_login_network_site_url($url, $path, $scheme) {
        return $this->rewrite_wp_login_target($url);
    }

    public function rewrite_login_url($login_url, $redirect, $force_reauth) {
        return $this->rewrite_wp_login_target($login_url);
    }

    public function rewrite_simple_login_url($url, $redirect = '') {
        return $this->rewrite_wp_login_target($url);
    }

    public function rewrite_register_url($url) {
        return $this->rewrite_wp_login_target($url);
    }

    public function rewrite_login_redirect($location, $status) {
        return $this->rewrite_wp_login_target($location);
    }

    private function bounded_int($input, $key, $min, $max, $default) {
        $value = isset($input[$key]) ? absint($input[$key]) : $default;
        return max($min, min($max, $value));
    }

    public function security_init() {
        remove_action('wp_head', 'wp_generator');
        remove_action('wp_head', 'rsd_link');
        remove_action('wp_head', 'wlwmanifest_link');
        remove_action('wp_head', 'wp_shortlink_wp_head', 10);
        add_filter('the_generator', '__return_empty_string');
    }

    public function send_security_headers() {
        if (headers_sent() || !$this->get_setting('security_headers')) {
            return;
        }
        header_remove('X-Powered-By');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        $pp = trim((string) $this->get_setting('permissions_policy'));
        if ($pp !== '') {
            header('Permissions-Policy: ' . $pp);
        }
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
        header('X-Permitted-Cross-Domain-Policies: none');

        $mode = $this->get_setting('csp_mode');
        $policy = trim((string) $this->get_setting('csp_policy'));
        if ($policy !== '' && $mode === 'report-only') {
            header('Content-Security-Policy-Report-Only: ' . $policy);
        } elseif ($policy !== '' && $mode === 'enforce') {
            header('Content-Security-Policy: ' . $policy);
        }

        if (is_ssl() && $this->get_setting('hsts_enabled')) {
            $hsts = 'max-age=' . absint($this->get_setting('hsts_max_age'));
            if ($this->get_setting('hsts_include_subdomains')) {
                $hsts .= '; includeSubDomains';
            }
            header('Strict-Transport-Security: ' . $hsts);
        }
    }

    /** Cabeceras básicas también en wp-admin, sin CSP para no interferir con el editor. */
    public function send_admin_security_headers() {
        if (headers_sent() || !$this->get_setting('security_headers')) {
            return;
        }
        header_remove('X-Powered-By');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: SAMEORIGIN');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Cross-Origin-Opener-Policy: same-origin-allow-popups');
        header('X-Permitted-Cross-Domain-Policies: none');
    }

    public function filter_wp_headers($headers) {
        unset($headers['X-Powered-By'], $headers['x-powered-by']);
        if ($this->get_setting('block_xmlrpc')) {
            unset($headers['X-Pingback'], $headers['x-pingback']);
        }
        return $headers;
    }

    public function xmlrpc_enabled($enabled) {
        return $this->get_setting('block_xmlrpc') ? false : $enabled;
    }

    public function filter_xmlrpc_methods($methods) {
        if ($this->get_setting('block_xmlrpc')) {
            foreach (array('pingback.ping', 'pingback.extensions.getPingbacks', 'wp.getUsersBlogs') as $method) {
                unset($methods[$method]);
            }
        }
        return $methods;
    }

    public function block_xmlrpc_server($class) {
        if ($this->get_setting('block_xmlrpc') && defined('XMLRPC_REQUEST') && XMLRPC_REQUEST) {
            status_header(403);
            exit('XML-RPC disabled.');
        }
        return $class;
    }

    public function filter_rest_user_endpoints($endpoints) {
        if (!$this->get_setting('block_user_enumeration') || current_user_can('edit_posts')) {
            return $endpoints;
        }
        foreach (array_keys($endpoints) as $route) {
            if (preg_match('#^/wp/v2/users(?:/|$)#', $route)) {
                unset($endpoints[$route]);
            }
        }
        return $endpoints;
    }

    public function guard_rest_user_routes($result, $server, $request) {
        if (!$this->get_setting('block_user_enumeration') || current_user_can('edit_posts')) {
            return $result;
        }
        $route = $request->get_route();
        if (preg_match('#^/wp/v2/users(?:/|$)#', $route)) {
            return new WP_Error('wshp_forbidden', 'Endpoint no disponible.', array('status' => 404));
        }
        return $result;
    }

    public function filter_sitemap_provider($provider, $name) {
        if ($this->get_setting('block_user_enumeration') && $name === 'users') {
            return false;
        }
        return $provider;
    }

    public function filter_oembed_author_data($data, $post, $width, $height) {
        if ($this->get_setting('block_user_enumeration') && !is_user_logged_in() && is_array($data)) {
            $data['author_name'] = get_bloginfo('name');
            $data['author_url'] = home_url('/');
        }
        return $data;
    }

    public function filter_author_link($link, $author_id, $author_nicename) {
        if ($this->get_setting('block_author_pages') && !is_user_logged_in()) {
            return home_url('/');
        }
        return $link;
    }

    public function block_author_enumeration() {
        if (is_user_logged_in()) {
            return;
        }
        // block_author_pages es independiente de block_user_enumeration:
        // cada opción manda sobre lo suyo (enlaces en filter_author_link).
        // ?author=N (enumeración por ID) se corta si está activado; las páginas
        // /author/nombre/ sólo si el administrador activa block_author_pages.
        $numeric = !empty($_GET['author']) && is_scalar($_GET['author']) && preg_match('/^\d+$/', trim((string) $_GET['author'])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        if (($numeric && $this->get_setting('block_user_enumeration'))
            || (is_author() && $this->get_setting('block_author_pages'))) {
            global $wp_query;
            if ($wp_query instanceof WP_Query) {
                $wp_query->set_404();
            }
            status_header(404);
            nocache_headers();
            // Dejar que el tema renderice su 404 normal (sin exit con cuerpo vacío).
            return;
        }
    }

    public function harden_filetype($data, $file, $filename, $mimes, $real_mime = false) {
        if (!$this->get_setting('harden_uploads')) {
            return $data;
        }
        if ($this->filename_is_dangerous($filename)) {
            return array('ext' => false, 'type' => false, 'proper_filename' => false);
        }
        return $data;
    }

    public function upload_prefilter($file) {
        if (!$this->get_setting('harden_uploads')) {
            return $file;
        }
        $name = isset($file['name']) ? $file['name'] : '';
        if ($this->filename_is_dangerous($name)) {
            $file['error'] = 'Archivo rechazado por la política de seguridad.';
        }
        return $file;
    }

    private function filename_is_dangerous($filename) {
        $filename = strtolower((string) $filename);
        if (strpos($filename, "\0") !== false || preg_match('/[. ]$/', $filename)) {
            return true; // Null byte y trucos de punto/espacio final (Windows).
        }
        if ($this->get_setting('block_svg_html_uploads') && preg_match('/\.(svg|svgz|html|htm|xhtml)$/i', $filename)) {
            return true;
        }
        $base = basename(str_replace('\\', '/', $filename));
        if (in_array($base, array('.htaccess', '.user.ini', 'web.config'), true)) {
            return true;
        }
        // Sólo extensión ejecutable REAL al final (logo.inc.png / captura.com.png /
        // banner.pl.jpg son imágenes legítimas y deben pasar).
        if (preg_match('/\.(php\d*|phtml|pht|phar|phps|inc|cgi|pl|py|rb|sh|bash|shtml|shtm|asp|aspx|jsp|jspx|cfm|cfml|exe|com|bat|cmd|dll|so|htaccess)$/i', $filename)
            || preg_match('/\.user\.ini$/i', $filename)) {
            return true;
        }
        // Doble extensión ejecutable de verdad (shell.php.jpg): algunos Apache con
        // multiviews/handlers por segmento podrían ejecutarla. inc/pl/com en medio no cuentan.
        if (substr_count($filename, '.') >= 2 && preg_match('/\.(php\d*|phtml|pht|phar|phps|cgi|shtml|shtm|asp|aspx|jsp|jspx|cfm|cfml)\.[a-z0-9]+$/i', $filename)) {
            return true;
        }
        return false;
    }

    public function generic_login_error($error) {
        return 'No se ha podido iniciar sesión con esas credenciales.';
    }

    /**
     * Cada IP es exacta: no se aceptan rangos o cabeceras reenviadas por el cliente.
     * Los administradores autenticados no reciben bloqueos automáticos para evitar autoexclusiones.
     */
    private function normalize_ip($ip) {
        $ip = trim((string) $ip);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return '';
        }
        $binary = @inet_pton($ip);
        $canonical = $binary !== false ? @inet_ntop($binary) : false;
        return $canonical !== false ? strtolower((string) $canonical) : strtolower($ip);
    }

    private function clean_ip_allowlist($raw) {
        $ips = array();
        $parts = preg_split('/[\s,;]+/', (string) $raw);
        foreach (($parts === false ? array() : $parts) as $candidate) {
            $candidate = trim($candidate);
            $clean = $this->normalize_ip_or_cidr($candidate);
            if ($clean !== '') {
                $ips[$clean] = $clean;
            }
            if (count($ips) >= 40) {
                break;
            }
        }
        return implode("\n", array_values($ips));
    }

    private function normalize_ip_or_cidr($value) {
        $value = trim((string) $value);
        if (strpos($value, '/') === false) {
            return $this->normalize_ip($value);
        }
        $parts = explode('/', $value, 2);
        $ip = $this->normalize_ip($parts[0]);
        if ($ip === '' || !isset($parts[1]) || !preg_match('/^\d{1,3}$/', trim($parts[1]))) {
            return '';
        }
        $prefix = (int) trim($parts[1]);
        $max = strpos($ip, ':') !== false ? 128 : 32;
        if ($prefix < 0 || $prefix > $max) {
            return '';
        }
        return $ip . '/' . $prefix;
    }

    private function ip_in_cidr($ip, $cidr) {
        $parts = explode('/', (string) $cidr, 2);
        if (count($parts) !== 2) {
            return $this->normalize_ip($ip) === $this->normalize_ip($parts[0]);
        }
        $ip_bin = @inet_pton($this->normalize_ip($ip));
        $net_bin = @inet_pton($this->normalize_ip($parts[0]));
        if ($ip_bin === false || $net_bin === false || strlen($ip_bin) !== strlen($net_bin)) {
            return false;
        }
        $prefix = (int) $parts[1];
        $bytes = intdiv($prefix, 8);
        $bits = $prefix % 8;
        if ($bytes > 0 && substr($ip_bin, 0, $bytes) !== substr($net_bin, 0, $bytes)) {
            return false;
        }
        if ($bits === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $bits)) & 0xFF;
        return (ord($ip_bin[$bytes]) & $mask) === (ord($net_bin[$bytes]) & $mask);
    }

    private function ip_matches_list($ip, $list) {
        foreach (explode("\n", (string) $list) as $entry) {
            $entry = trim($entry);
            if ($entry !== '' && $this->ip_in_cidr($ip, $entry)) {
                return true;
            }
        }
        return false;
    }

    private function ip_is_allowed($ip) {
        $ip = $this->normalize_ip($ip);
        if ($ip === '') {
            return true; // No bloquear IP no determinables.
        }
        if (!array_key_exists($ip, $this->ip_allowed_cache)) {
            $allowlist = $this->clean_ip_allowlist($this->get_setting('ip_allowlist'));
            $this->ip_allowed_cache[$ip] = $this->ip_matches_list($ip, $allowlist);
        }
        return $this->ip_allowed_cache[$ip];
    }

    private function is_public_client_ip($ip) {
        return (bool) filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
    }

    /** Sin cabeceras IP falsificables: la confianza del proxy debe estar en el servidor. */
    public function enforce_ip_bans() {
        if ((defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }
        $req_path = isset($_SERVER['REQUEST_URI']) ? (string) wp_parse_url(wp_unslash($_SERVER['REQUEST_URI']), PHP_URL_PATH) : '';
        if (substr(strtolower($req_path), -12) === '/wp-cron.php') {
            return; // El loopback de cron nunca debe recibir 403 por un baneo.
        }
        $ip = $this->client_ip();
        if ($this->ip_is_allowed($ip) || !$this->is_public_client_ip($ip)) {
            return;
        }
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        $ban = $this->get_active_ip_ban($ip);
        if (!$ban) {
            return;
        }
        $this->audit('ip_blocked_hit', 'Solicitud rechazada desde una IP temporal o manualmente bloqueada');
        status_header(403);
        nocache_headers();
        if (!empty($ban['expires_at'])) {
            $expires_ts = strtotime($ban['expires_at'] . ' UTC');
            $retry = $expires_ts === false ? 60 : max(1, $expires_ts - time());
            header('Retry-After: ' . $retry, true);
        }
        header('X-Robots-Tag: noindex, nofollow', true);
        wp_die('Acceso temporalmente restringido por seguridad.', 'Acceso denegado', array('response' => 403));
    }

    private function get_active_ip_ban($ip) {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_ip_blocks';
        // Almacenar en UTC; no usar NOW() si MySQL funciona en otra zona horaria.
        return $wpdb->get_row($wpdb->prepare(
            "SELECT ip, source, reason, created_at, expires_at FROM {$table} WHERE ip = %s AND (expires_at IS NULL OR expires_at > %s) LIMIT 1",
            $ip, gmdate('Y-m-d H:i:s')
        ), ARRAY_A);
    }

    private function ban_ip($ip, $reason, $duration, $source = 'auto') {
        $ip = $this->normalize_ip($ip);
        if (!$this->is_public_client_ip($ip) || $this->ip_is_allowed($ip)) {
            return false;
        }
        // Nunca sustituir un bloqueo manual/permanente por uno automático.
        $existing = $this->get_active_ip_ban($ip);
        if ($existing && $source === 'auto') {
            return false;
        }
        if ($existing && $existing['source'] === 'manual' && empty($existing['expires_at']) && (int) $duration > 0) {
            return false; // No degradar un bloqueo manual permanente a temporal.
        }
        $duration = (int) $duration;
        $expires = $duration > 0 ? gmdate('Y-m-d H:i:s', time() + min($duration, 30 * DAY_IN_SECONDS)) : null;
        $source = $source === 'manual' ? 'manual' : 'auto';
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_ip_blocks';
        $result = $wpdb->replace($table, array(
            'ip' => $ip, 'source' => $source,
            'reason' => substr(sanitize_text_field($reason), 0, 160),
            'created_at' => gmdate('Y-m-d H:i:s'), 'expires_at' => $expires,
        ), array('%s', '%s', '%s', '%s', '%s'));
        if ($result === false) {
            return false;
        }
        $this->audit($source === 'manual' ? 'ip_blocked_manual' : 'ip_blocked_auto',
            $source === 'manual' ? 'Administrador bloqueó manualmente una IP' : 'Bloqueo automático temporal de IP',
            0, array('blocked_ip' => $ip, 'reason' => $reason, 'expires_utc' => $expires));
        return true;
    }

    /** Sólo se cuentan los dos eventos de acceso oculto; un 404 aislado NO implica un ataque. */
    private function record_malicious_probe($event) {
        if (!$this->get_setting('auto_ip_block_enabled') || !$this->custom_login_enabled()) {
            return;
        }
        // No crear un bloqueo contra una sesión administrativa legítima.
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return;
        }
        $ip = $this->client_ip();
        if (!$this->is_public_client_ip($ip) || $this->ip_is_allowed($ip)) {
            return;
        }
        $key = self::AUTO_BLOCK_WINDOW_KEY . substr(hash_hmac('sha256', $ip, wp_salt('auth')), 0, 32);
        $state = get_transient($key);
        $state = is_array($state) ? $state : array('count' => 0, 'start' => time());
        $window = max(60, (int) $this->get_setting('probe_window'));
        if (empty($state['start']) || (int) $state['start'] + $window <= time()) {
            $state = array('count' => 0, 'start' => time());
        }
        $state['count'] = (int) $state['count'] + 1;
        if ($state['count'] >= (int) $this->get_setting('probe_threshold')) {
            if ($this->ban_ip($ip, 'Intentos reiterados de acceder a rutas de login ocultas (' . $event . ')', (int) $this->get_setting('probe_lockout'))) {
                delete_transient($key);
                return;
            }
            // Una IP ya bloqueada no debe provocar escrituras repetidas a la BD.
            delete_transient($key);
            return;
        }
        set_transient($key, $state, $window);
    }

    private function cleanup_expired_ip_bans() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_ip_blocks';
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE expires_at IS NOT NULL AND expires_at <= %s", gmdate('Y-m-d H:i:s')));
    }

    private function client_ip() {
        if ($this->client_ip_cache !== null) {
            return $this->client_ip_cache;
        }
        $ip = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '0.0.0.0';
        $ip = filter_var($ip, FILTER_VALIDATE_IP) ? $this->normalize_ip($ip) : '0.0.0.0';
        // Cabeceras de proxy SÓLO si REMOTE_ADDR es un proxy declarado de confianza
        // en el admin (vacío por defecto). Sin eso, X-Forwarded-For es falsificable.
        $trusted = $this->clean_ip_allowlist($this->get_setting('trusted_proxies'));
        if ($trusted !== '' && $this->ip_matches_list($ip, $trusted)) {
            $cf = isset($_SERVER['HTTP_CF_CONNECTING_IP']) ? trim((string) $_SERVER['HTTP_CF_CONNECTING_IP']) : '';
            if (filter_var($cf, FILTER_VALIDATE_IP)) {
                $ip = $this->normalize_ip($cf);
            } elseif (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
                $chain = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
                // Recorrer desde la derecha saltando proxies de confianza:
                // la primera IP no confiable es el cliente real.
                for ($i = count($chain) - 1; $i >= 0; $i--) {
                    $candidate = $this->normalize_ip($chain[$i]);
                    if ($candidate === '') {
                        break;
                    }
                    $ip = $candidate;
                    if (!$this->ip_matches_list($candidate, $trusted)) {
                        break;
                    }
                }
            }
        }
        $filtered = apply_filters('wshp_client_ip', $ip);
        $this->client_ip_cache = $this->normalize_ip(filter_var($filtered, FILTER_VALIDATE_IP) ? (string) $filtered : $ip);
        return $this->client_ip_cache;
    }

    /* ================= Cortafuegos de accesos maliciosos (1.8.0) =================
     * Corta en init, antes de que WordPress procese la petición, los patrones
     * inequívocos de escaneo/explotación. No inspecciona el cuerpo POST de
     * formularios (sólo URL/query y, en xmlrpc.php, el método invocado), no
     * bloquea países ni rangos, y nunca actúa contra un administrador con
     * sesión, una IP de la lista blanca, cron o WP-CLI.
     */

    private function waf_is_exempt_request() {
        if (defined('WP_CLI') && WP_CLI) {
            return true;
        }
        if (defined('DOING_CRON') && DOING_CRON) {
            return true;
        }
        $path = '/' . $this->request_relative_path();
        if (substr($path, -12) === '/wp-cron.php') {
            return true;
        }
        if (is_user_logged_in() && current_user_can('manage_options')) {
            return true;
        }
        // Ninguna regla WAF corta a un usuario autenticado dentro de wp-admin
        // (editores/autores filtrando por ?author=N, etc.).
        if (is_user_logged_in() && strpos($path, '/wp-admin/') === 0) {
            return true;
        }
        $ip = $this->client_ip();
        return $this->ip_is_allowed($ip) || !$this->is_public_client_ip($ip);
    }

    private function waf_normalize($value) {
        $value = (string) $value;
        // Doble decodificación: %252e%252e%252f también es traversal.
        for ($i = 0; $i < 2; $i++) {
            $decoded = rawurldecode($value);
            if ($decoded === $value) {
                break;
            }
            $value = $decoded;
        }
        $value = str_replace('\\', '/', $value);
        $value = (string) preg_replace('/[\x00-\x1f\x7f]+/', ' ', $value);
        return strtolower(trim((string) $value));
    }

    /**
     * Detección pura (sin estado): devuelve el motivo o '' si la petición es
     * legítima. $query es el array de parámetros; los de búsqueda se excluyen
     * del escaneo de inyección para no castigar búsquedas con comillas.
     */
    private function waf_detect($method, $path, $query, $user_agent, $xmlrpc_body = '') {
        $method = strtoupper((string) $method);
        $path = '/' . ltrim($this->waf_normalize($path), '/');
        $ua = strtolower((string) $user_agent);

        if ($this->get_setting('waf_block_methods')
            && in_array($method, array('TRACE', 'TRACK', 'CONNECT', 'DEBUG', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK'), true)) {
            return 'metodo_http_anomalo';
        }

        if ($this->get_setting('waf_block_scanners') && $ua !== '') {
            $scanners = array('sqlmap', 'nikto', 'nmap', 'masscan', 'zgrab', 'gobuster', 'dirbuster',
                'dirsearch', 'ffuf', 'feroxbuster', 'wpscan', 'hydra', 'medusa', 'acunetix', 'netsparker',
                'nessus', 'openvas', 'nuclei', 'whatweb', 'joomscan', 'droopescan', 'cmsmap', 'arachni',
                'commix', 'skipfish', 'w3af', 'havij');
            foreach ($scanners as $scanner) {
                if (strpos($ua, $scanner) !== false) {
                    return 'escaner_conocido';
                }
            }
        }

        if ($this->get_setting('waf_block_sensitive')) {
            $sensitive = array(
                '~(^|/)\.env(\.|/|$)~', '~(^|/)\.(git|svn|hg)(/|$)~', '~(^|/)\.aws(/|$)~',
                '~(^|/)\.ssh(/|$)~', '~(^|/)id_rsa(\.|$)~', '~(^|/)\.ht(access|passwd)$~',
                '~wp-config\.php~', '~(^|/)phpinfo\.php$~', '~(^|/)debug\.log$~',
                '~(^|/)error_log$~', '~(^|/)\.ds_store$~', '~(^|/)composer\.lock$~',
                '~\.(sql|sql\.gz|bak|old|orig|save|swp|dist)$~',
                '~(^|/)(backup|backups|dump|database|db-backup|site-backup|wordpress-backup|wp-backup)[^/]*\.(zip|tar|tar\.gz|tgz|gz|rar|7z)$~',
                '~(^|/)(c99|r57|shell|webshell|wso|alfa|b374k|mini-shell|eval-stdin)([-_][^/]*)?\.php$~',
                '~(^|/)(adminer|phpmyadmin|pma)(/|\.php$|$)~',
                '~/wp-content/uploads/.*\.(php|phtml|phar|php[0-9])$~',
                '~/wp-content/plugins/wp-file-manager/~',
                '~(^|/)(config|configuration)\.php\.(bak|old|txt|save)$~',
            );
            foreach ($sensitive as $pattern) {
                if (preg_match($pattern, $path)) {
                    return 'ruta_sensible';
                }
            }
        }

        if ($this->get_setting('waf_block_enumeration')) {
            // Sólo frontend y sin sesión: /wp-admin/edit.php?author=2 de un editor es legítimo.
            if (!is_user_logged_in() && strpos($path, '/wp-admin/') !== 0
                && isset($query['author']) && is_scalar($query['author']) && preg_match('/^\d+$/', trim((string) $query['author']))) {
                return 'enumeracion_autor';
            }
            // REST /wp/v2/users lo gestiona guard_rest_user_routes() con 404 y SIN
            // strike WAF: un bloque/tema que lo consulte no debe banear la IP.
        }

        // XML-RPC: métodos de fuerza bruta / pingback aunque XML-RPC esté activo.
        if (substr($path, -11) === '/xmlrpc.php' && $method === 'POST' && $xmlrpc_body !== '') {
            if (preg_match('/<methodName>\s*(system\.multicall|wp\.getUsersBlogs|metaWeblog\.getUsersBlogs|pingback\.ping|pingback\.extensions\.getPingbacks)\s*<\/methodName>/i', $xmlrpc_body)) {
                return 'xmlrpc_metodo_abuso';
            }
        }

        if ($this->get_setting('waf_block_injection')) {
            // No escanear el panel: el editor y Elementor usan parámetros ricos.
            $in_admin = strpos($path, '/wp-admin/') === 0;
            if (!$in_admin) {
                $parts = array($path);
                $this->waf_flatten_query((array) $query, $parts, 0);
                $haystack = implode(' ', $parts);
                $injection = array(
                    '~(\.\./|\.\.\\\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)~' => 'traversal_lfi',
                    '~(php|data|expect|zip|phar|glob)://~' => 'wrapper_lfi_rfi',
                    '~\bunion\s+(all\s+)?select\b~' => 'sqli',
                    '~\binformation_schema\b~' => 'sqli',
                    '~\b(sleep|benchmark|extractvalue|updatexml)\s*\(~' => 'sqli',
                    '~(\'|\")\s*or\s+(\'|\")?\d+(\'|\")?\s*=\s*(\'|\")?\d+~' => 'sqli',
                    '~\bwaitfor\s+delay\b~' => 'sqli',
                    '~<\s*(script|iframe|svg|object|embed|math)[\s>]~' => 'xss',
                    '~<\s*[^>]+\bon(error|load|click|mouseover|focus)\s*=~' => 'xss',
                    '~javascript\s*:\s*(alert|document|eval)~' => 'xss',
                    '~(;|\||&&|\$\(|`)\s*(wget|curl|bash|sh|nc|ncat|python|perl|chmod|rm\s+-)~' => 'rce',
                    '~\b(base64_decode|eval|system|shell_exec|passthru)\s*\(~' => 'rce',
                );
                foreach ($injection as $pattern => $reason) {
                    if (preg_match($pattern, $haystack)) {
                        return $reason;
                    }
                }
            }
        }

        return '';
    }

    /** Aplana query escalar y tipo array (?a[]=UNION SELECT) con límites anti-abuso. */
    private function waf_flatten_query($query, &$parts, $depth) {
        if ($depth > 4 || count($parts) >= 100) {
            return;
        }
        foreach ((array) $query as $key => $value) {
            if (count($parts) >= 100) {
                return;
            }
            if (in_array(strtolower((string) $key), array('s', 'search', 'q', 'query'), true)) {
                continue;
            }
            if (is_array($value)) {
                $this->waf_flatten_query($value, $parts, $depth + 1);
            } elseif (is_scalar($value)) {
                $parts[] = $this->waf_normalize(substr((string) $value, 0, 2000));
            }
        }
    }

    private function waf_record_event($ip, $method, $path, $reason, $action, $user_agent) {
        global $wpdb;
        // Anti-inundación: como máximo una fila por IP+motivo cada 5 minutos.
        $throttle = 'wshp_waf_log_' . substr(hash_hmac('sha256', $ip . '|' . $reason, wp_salt('auth')), 0, 24);
        if (get_transient($throttle)) {
            return;
        }
        set_transient($throttle, 1, 300);
        $table = $wpdb->prefix . 'wshp_waf_events';
        $wpdb->insert($table, array(
            'created_at' => gmdate('Y-m-d H:i:s'),
            'ip'         => $ip,
            'method'     => substr(strtoupper((string) $method), 0, 12),
            'path'       => substr(sanitize_text_field($path), 0, 500),
            'reason'     => sanitize_key($reason),
            'action'     => sanitize_key($action),
            'user_agent' => substr(sanitize_text_field((string) $user_agent), 0, 255),
        ), array('%s', '%s', '%s', '%s', '%s', '%s', '%s'));
    }

    /**
     * Suma un intento malicioso a la IP; al llegar al umbral la bloquea
     * temporalmente (salvo modo «sólo registrar»). Devuelve true si la IP
     * ha quedado bloqueada ahora.
     */
    private function waf_strike($ip, $reason) {
        if (!$this->get_setting('waf_auto_ban') || $this->get_setting('waf_log_only')) {
            return false;
        }
        if (!$this->is_public_client_ip($ip) || $this->ip_is_allowed($ip)) {
            return false;
        }
        $key = 'wshp_waf_' . substr(hash_hmac('sha256', $ip, wp_salt('auth')), 0, 32);
        $window = max(60, (int) $this->get_setting('waf_window'));
        $state = get_transient($key);
        $state = is_array($state) ? $state : array('count' => 0, 'start' => time());
        if (empty($state['start']) || (int) $state['start'] + $window <= time()) {
            $state = array('count' => 0, 'start' => time());
        }
        $state['count'] = (int) $state['count'] + 1;
        if ($state['count'] >= max(2, (int) $this->get_setting('waf_threshold'))) {
            delete_transient($key);
            return $this->ban_ip($ip, 'Cortafuegos: accesos maliciosos reiterados (' . sanitize_key($reason) . ')',
                (int) $this->get_setting('waf_lockout'));
        }
        set_transient($key, $state, max(1, (int) $state['start'] + $window - time()));
        return false;
    }

    private function waf_block_response($reason) {
        status_header(403);
        nocache_headers();
        header('X-Robots-Tag: noindex, nofollow', true);
        header('Content-Type: text/plain; charset=UTF-8', true);
        echo 'Acceso denegado por seguridad.';
        exit;
    }

    public function waf_guard() {
        if (!$this->get_setting('waf_enabled') || $this->waf_is_exempt_request()) {
            return;
        }
        $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
        $path = '/' . $this->request_relative_path();
        $query = array();
        if (!empty($_SERVER['QUERY_STRING'])) {
            parse_str((string) $_SERVER['QUERY_STRING'], $query);
        }
        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';

        $xmlrpc_body = '';
        if (substr(strtolower($path), -11) === '/xmlrpc.php' && $method === 'POST') {
            // Sólo se lee el cuerpo en xmlrpc.php para ver el método invocado.
            $raw = file_get_contents('php://input', false, null, 0, 65536);
            $xmlrpc_body = is_string($raw) ? $raw : '';
        }

        $reason = $this->waf_detect($method, $path, $query, $ua, $xmlrpc_body);
        if ($reason === '') {
            return;
        }
        $ip = $this->client_ip();
        $log_only = (bool) $this->get_setting('waf_log_only');
        $banned = $this->waf_strike($ip, $reason);
        $this->waf_record_event($ip, $method, $path, $reason,
            $log_only ? 'registrado' : ($banned ? 'ip_bloqueada' : 'cortado'), $ua);
        if (!$log_only) {
            $this->waf_block_response($reason);
        }
    }

    /** Usuarios de login inexistentes/comunes: corte inmediato y suma al contador. */
    public function waf_bad_login_user_guard($user, $username, $password) {
        if (!$this->get_setting('waf_enabled') || !$this->get_setting('waf_block_bad_login_users')) {
            return $user;
        }
        if ($user instanceof WP_User || trim((string) $username) === '' || trim((string) $password) === '') {
            return $user;
        }
        if ($this->waf_is_exempt_request()) {
            return $user;
        }
        $identifier = trim((string) $username);
        $exists = is_email($identifier) ? get_user_by('email', $identifier) : get_user_by('login', $identifier);
        if ($exists) {
            return $user; // Cuenta real: manda el rate limiting de contraseña.
        }
        $common = array('admin', 'administrator', 'administrador', 'test', 'testing', 'user', 'usuario',
            'wordpress', 'wpadmin', 'webmaster', 'root', 'demo', 'guest', 'support', 'soporte', 'info',
            'sales', 'marketing', 'seo', 'editor', 'author', 'manager', 'default', 'temp', 'null');
        $is_common = in_array(strtolower($identifier), $common, true);
        $ip = $this->client_ip();
        $reason = $is_common ? 'login_usuario_comun_inexistente' : 'login_usuario_inexistente';
        // Un typo en el usuario no suma strike ni banea: sólo los usuarios
        // comunes de escaneo (admin/test/root…) cuentan para el auto-baneo,
        // que además viene desactivado por defecto en 1.8.1.
        $banned = $is_common ? $this->waf_strike($ip, $reason) : false;
        $this->waf_record_event($ip, 'POST', '/wp-login.php', $reason,
            $this->get_setting('waf_log_only') ? 'registrado' : ($banned ? 'ip_bloqueada' : 'cortado'),
            isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '');
        if ($this->get_setting('waf_log_only')) {
            return $user;
        }
        // Error genérico: no revelar si la cuenta existe.
        return new WP_Error('wshp_waf_login', 'No se ha podido iniciar sesión con esas credenciales.');
    }

    public function render_registration_honeypot() {
        if (!$this->get_setting('waf_enabled') || !$this->get_setting('waf_guard_registration')) {
            return;
        }
        echo '<p style="position:absolute;left:-9999px" aria-hidden="true"><label>Deja este campo vacío'
            . '<input type="text" name="wshp_hp" tabindex="-1" autocomplete="off"></label></p>';
    }

    public function guard_registration($errors, $sanitized_user_login, $user_email) {
        if (!$this->get_setting('waf_enabled') || !$this->get_setting('waf_guard_registration')
            || $this->waf_is_exempt_request()) {
            return $errors;
        }
        $ip = $this->client_ip();
        $reason = '';
        if (!empty($_POST['wshp_hp'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            $reason = 'registro_honeypot';
        } elseif (preg_match('/(^|[^a-z])(casino|viagra|backlink|free-?followers|crypto-?invest)([^a-z]|$)/i', (string) $sanitized_user_login)) {
            $reason = 'registro_spam';
        } else {
            $at = strrchr((string) $user_email, '@');
            $domain = $at === false ? '' : strtolower(substr($at, 1));
            $disposable = array('mailinator.com', 'guerrillamail.com', '10minutemail.com', 'tempmail.com',
                'throwawaymail.com', 'yopmail.com', 'sharklasers.com', 'getnada.com', 'maildrop.cc');
            if (in_array($domain, $disposable, true)) {
                $reason = 'registro_email_desechable';
            }
        }
        if ($reason === '') {
            // Límite configurable por IP y hora (0 = sin límite). Por defecto 10:
            // oficinas/NAT/proxies compartidos no deben quedarse fuera por 3 registros.
            $limit = (int) $this->get_setting('registration_limit_per_hour');
            $key = 'wshp_reg_' . substr(hash_hmac('sha256', $ip, wp_salt('auth')), 0, 32);
            $count = (int) get_transient($key);
            if ($limit > 0 && $count >= $limit) {
                $reason = 'registro_limite_ip';
            } else {
                set_transient($key, $count + 1, HOUR_IN_SECONDS);
            }
        }
        if ($reason !== '') {
            // Sin strike de baneo: un falso positivo de registro no debe banear la IP.
            $banned = false;
            $this->waf_record_event($ip, 'POST', '/wp-login.php?action=register', $reason,
                $this->get_setting('waf_log_only') ? 'registrado' : ($banned ? 'ip_bloqueada' : 'cortado'),
                isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '');
            if (!$this->get_setting('waf_log_only')) {
                $errors->add('wshp_waf_registration', 'No se ha podido completar el registro.');
            }
        }
        return $errors;
    }

    public function guard_comment_spam($commentdata) {
        if (!$this->get_setting('waf_enabled') || !$this->get_setting('waf_guard_comments')
            || $this->waf_is_exempt_request()) {
            return $commentdata;
        }
        if (!empty($commentdata['user_id']) || is_user_logged_in()) {
            return $commentdata;
        }
        $content = isset($commentdata['comment_content']) ? (string) $commentdata['comment_content'] : '';
        $links = preg_match_all('#https?://|www\.|\[url[=\]]#i', $content);
        if ($links > 3) {
            $ip = $this->client_ip();
            $banned = $this->waf_strike($ip, 'comentario_spam_enlaces');
            $this->waf_record_event($ip, 'POST', '/wp-comments-post.php', 'comentario_spam_enlaces',
                $this->get_setting('waf_log_only') ? 'registrado' : ($banned ? 'ip_bloqueada' : 'spam'),
                isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '');
            if (!$this->get_setting('waf_log_only')) {
                $commentdata['comment_approved'] = 'spam';
            }
        }
        return $commentdata;
    }

    private function brute_key($type, $value) {
        return 'wshp_bf_' . $type . '_' . substr(hash_hmac('sha256', strtolower((string) $value), wp_salt('auth')), 0, 32);
    }

    private function canonical_login_identifier($username) {
        $identifier = trim((string) $username);
        if ($identifier === '') {
            return '';
        }

        $user = false;
        if (is_email($identifier)) {
            $user = get_user_by('email', $identifier);
        }
        if (!$user) {
            $user = get_user_by('login', $identifier);
        }

        // Si la cuenta existe, email y nombre de usuario comparten el mismo bucket.
        return $user instanceof WP_User ? 'uid:' . $user->ID : strtolower($identifier);
    }

    private function get_bf_record($key) {
        $data = get_transient($key);
        return is_array($data) ? $data : array('count' => 0, 'locked_until' => 0, 'alerted' => 0);
    }

    private function is_locked($key) {
        $data = $this->get_bf_record($key);
        return !empty($data['locked_until']) && (int) $data['locked_until'] > time();
    }

    private function bump_bf_record($key, $threshold, $hard_lock = true) {
        $window = absint($this->get_setting('bf_window'));
        $lockout = absint($this->get_setting('bf_lockout'));
        $data = $this->get_bf_record($key);
        $now = time();
        // Ventana fija desde el primer fallo: no se renueva con cada intento.
        if (empty($data['window_start']) || (int) $data['window_start'] + $window <= $now) {
            $data = array('count' => 0, 'locked_until' => 0, 'alerted' => 0, 'window_start' => $now);
        }
        $data['count'] = (int) $data['count'] + 1;
        $data['alerted'] = !empty($data['alerted']) ? 1 : 0;

        if ($hard_lock && $data['count'] >= $threshold) {
            $data['locked_until'] = $now + $lockout;
            set_transient($key, $data, $lockout);
        } else {
            $data['locked_until'] = 0;
            set_transient($key, $data, max(1, (int) $data['window_start'] + $window - $now));
        }
        return $data;
    }

    public function bruteforce_guard($user, $username, $password) {
        if (!$this->get_setting('bruteforce_enabled') || trim((string) $username) === '') {
            return $user;
        }
        $ip = $this->client_ip();
        $ip_key = $this->brute_key('ip', $ip);
        // Comprobar primero la IP evita búsquedas de usuario innecesarias bajo ataque.
        if ($this->is_locked($ip_key)) {
            $this->audit('login_blocked', 'Intento bloqueado por IP', 0, array('ip' => $ip));
            return new WP_Error('wshp_rate_limited', 'Demasiados intentos. Inténtalo de nuevo más tarde.');
        }
        $account = $this->canonical_login_identifier($username);
        $pair = $this->brute_key('pair', $ip . '|' . $account);

        // No se bloquea sólo por nombre de usuario: eso permitiría a un tercero
        // provocar un DoS contra una cuenta conocida desde IPs distribuidas.
        if ($this->is_locked($pair)) {
            $this->audit('login_blocked', 'Intento bloqueado por rate limiting', 0, array('identifier' => sanitize_text_field($username), 'ip' => $ip));
            return new WP_Error('wshp_rate_limited', 'Demasiados intentos. Inténtalo de nuevo más tarde.');
        }
        return $user;
    }

    public function record_failed_login($username, $error = null) {
        $ip = $this->client_ip();
        // El hook wp_login_failed también se dispara cuando la contraseña era
        // correcta pero falló TOTP, faltaban campos o una solicitud ya estaba
        // bloqueada. No sumar esos casos al contador de contraseñas fallidas.
        if ($error instanceof WP_Error && method_exists($error, 'get_error_codes')) {
            $error_codes = (array) $error->get_error_codes();
            $non_password_codes = array('wshp_rate_limited', 'wshp_identifier_missing', 'wshp_identity_mismatch',
                'empty_username', 'empty_password');
            $credential_failure = false;
            foreach ($error_codes as $code) {
                $code = (string) $code;
                if (strpos($code, 'wshp_2fa_') === 0 || in_array($code, $non_password_codes, true)) {
                    continue;
                }
                $credential_failure = true;
                break;
            }
            if (!$credential_failure && $error_codes) {
                $this->audit('login_non_password_rejection', 'Autenticación rechazada sin un fallo de credenciales confirmado', 0, array('ip' => $ip));
                return;
            }
        }
        if ($this->get_setting('bruteforce_enabled') && $this->is_locked($this->brute_key('ip', $ip))) {
            $this->audit('login_failed', 'Login rechazado durante un bloqueo IP', 0, array('ip' => $ip));
            return;
        }
        $account = $this->canonical_login_identifier($username);
        if ($this->get_setting('bruteforce_enabled')) {
            $pair_key = $this->brute_key('pair', $ip . '|' . $account);
            $ip_key = $this->brute_key('ip', $ip);
            // Un intento ya bloqueado no renueva el temporizador de bloqueo.
            if (!$this->is_locked($pair_key)) {
                $this->bump_bf_record($pair_key, absint($this->get_setting('bf_pair_attempts')), true);
            }
            $account_record = $this->bump_bf_record($this->brute_key('user', $account), absint($this->get_setting('bf_user_attempts')), false);
            if (!$this->is_locked($ip_key)) {
                $ip_record = $this->bump_bf_record($ip_key, absint($this->get_setting('bf_ip_attempts')), true);
                if ($this->get_setting('auto_ip_block_enabled') && (int) $ip_record['count'] >= absint($this->get_setting('bf_ip_attempts'))) {
                    $this->ban_ip($ip, 'Umbral de intentos fallidos de contraseña alcanzado', (int) $this->get_setting('probe_lockout'));
                }
            }

            if (!empty($account) && $account_record['count'] >= absint($this->get_setting('bf_user_attempts')) && empty($account_record['alerted'])) {
                $account_record['alerted'] = 1;
                set_transient($this->brute_key('user', $account), $account_record, absint($this->get_setting('bf_window')));
                $this->audit('login_account_attack_detected', 'Umbral de fallos alcanzado para una cuenta; no se bloquea globalmente para evitar DoS', 0, array('identifier' => sanitize_text_field($username)));
            }
        }
        $this->audit('login_failed', 'Inicio de sesión fallido', 0, array('identifier' => sanitize_text_field($username), 'ip' => $ip));
    }

    public function record_successful_login($user_login, $user) {
        $ip = $this->client_ip();
        $account = 'uid:' . $user->ID;
        delete_transient($this->brute_key('pair', $ip . '|' . $account));
        delete_transient($this->brute_key('user', $account));
        $this->audit('login_success', 'Inicio de sesión correcto', $user->ID, array('username' => $user_login, 'ip' => $ip));
    }

    private function current_login_action() {
        if (isset($_POST['action'])) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
            return sanitize_key(wp_unslash($_POST['action'])); // phpcs:ignore WordPress.Security.NonceVerification.Missing
        }
        if (isset($_GET['action'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            return sanitize_key(wp_unslash($_GET['action'])); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        }
        return 'login';
    }

    private function is_interactive_login_request() {
        $script = isset($_SERVER['SCRIPT_NAME']) ? basename((string) $_SERVER['SCRIPT_NAME']) : '';
        $is_login_endpoint = $script === 'wp-login.php' || (defined('WSHP_CUSTOM_LOGIN_REQUEST') && WSHP_CUSTOM_LOGIN_REQUEST);
        $action = $this->current_login_action();
        return $is_login_endpoint && ($action === '' || $action === 'login');
    }

    public function render_totp_login_field() {
        if (!$this->get_setting('two_factor_enabled')) {
            return;
        }
        echo '<p class="wshp-totp-field"><label for="wshp_totp">Código 2FA o recuperación<br><input type="text" name="wshp_totp" id="wshp_totp" class="input" inputmode="text" autocapitalize="characters" autocomplete="one-time-code" maxlength="24"></label></p>';
    }

    public function strict_login_identifier_guard($user, $username, $password) {
        if (!$this->get_setting('strict_login_identifier')) {
            return $user; // Desactivado por defecto: compatible con login por teléfono/DNI/SSO.
        }
        // Defensa final: en cualquier autenticación por usuario/contraseña, la cuenta
        // devuelta debe coincidir con el nombre de usuario o email introducido.
        if (!($user instanceof WP_User)) {
            return $user;
        }
        if (!apply_filters('wshp_strict_login_identifier_check', true, $user, $username)) {
            return $user;
        }

        $identifier = trim((string) $username);
        if ($identifier === '') {
            return new WP_Error('wshp_identifier_missing', 'No se ha podido iniciar sesión con esas credenciales.');
        }

        $matches_login = strcasecmp($identifier, (string) $user->user_login) === 0;
        $matches_email = is_email($identifier) && strcasecmp($identifier, (string) $user->user_email) === 0;

        if ($matches_login || $matches_email) {
            return $user;
        }

        $this->audit(
            'login_identity_mismatch',
            'Autenticación rechazada: el identificador introducido no coincide con la cuenta autenticada',
            $user->ID,
            array('identifier' => sanitize_text_field($identifier), 'resolved_login' => $user->user_login)
        );

        return new WP_Error('wshp_identity_mismatch', 'No se ha podido iniciar sesión con esas credenciales.');
    }

    /**
     * AES-256-GCM cifrado autenticado usando sales de WordPress. Las instalaciones
     * sin OpenSSL siguen siendo compatibles con el formato anterior, pero el
     * diagnóstico avisa del almacenamiento sin cifrar.
     */
    private function totp_encryption_available() {
        return function_exists('openssl_encrypt') && function_exists('openssl_decrypt')
            && in_array('aes-256-gcm', openssl_get_cipher_methods(), true);
    }

    private function encrypt_totp_secret($secret) {
        if (!$this->totp_encryption_available() || $secret === '') {
            return $secret;
        }
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt(
            (string) $secret, 'aes-256-gcm',
            hash('sha256', wp_salt('auth') . '|' . wp_salt('secure_auth') . '|wshp-totp-v1', true),
            OPENSSL_RAW_DATA, $iv, $tag, 'wshp-totp-v1'
        );
        return is_string($ciphertext) && strlen($tag) === 16
            ? 'wshp:v1:' . base64_encode($iv . $tag . $ciphertext)
            : (string) $secret;
    }

    private function decrypt_totp_secret($stored) {
        $stored = (string) $stored;
        if (strpos($stored, 'wshp:v1:') !== 0) {
            return $stored;
        }
        if (!$this->totp_encryption_available()) {
            return '';
        }
        $raw = base64_decode(substr($stored, 8), true);
        if (!is_string($raw) || strlen($raw) < 29) {
            return '';
        }
        $plaintext = openssl_decrypt(
            substr($raw, 28), 'aes-256-gcm',
            hash('sha256', wp_salt('auth') . '|' . wp_salt('secure_auth') . '|wshp-totp-v1', true),
            OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), 'wshp-totp-v1'
        );
        return is_string($plaintext) ? $plaintext : '';
    }

    private function read_totp_secret($user_id, $key) {
        if (!in_array($key, array('_wshp_2fa_secret', '_wshp_2fa_pending_secret'), true)) {
            return '';
        }
        $stored = (string) get_user_meta($user_id, $key, true);
        $secret = $this->decrypt_totp_secret($stored);
        // Migración diferida de secretos previos sin invalidar instalaciones existentes.
        if ($secret !== '' && $stored === $secret && $this->totp_encryption_available()) {
            update_user_meta($user_id, $key, $this->encrypt_totp_secret($secret), $stored);
        }
        return $secret;
    }

    /** Reautenticación de la sesión para operaciones sensibles de 2FA. */
    private function verify_2fa_management_stepup($target_user_id) {
        $actor_id = (int) get_current_user_id();
        if (!$actor_id || !$this->user_has_valid_2fa($actor_id)) {
            $this->set_2fa_admin_notice('error', 'Necesitas activar 2FA en tu propia cuenta antes de cambiar o regenerar los factores de otra cuenta.');
            $this->audit('2fa_management_denied', 'Cambio de 2FA sin factor propio habilitado', $target_user_id);
            return false;
        }
        $code = isset($_POST['wshp_2fa_confirm_code']) && is_scalar($_POST['wshp_2fa_confirm_code'])
            ? strtoupper(trim(sanitize_text_field(wp_unslash((string) $_POST['wshp_2fa_confirm_code'])))) : '';
        $secret = $this->read_totp_secret($actor_id, '_wshp_2fa_secret');
        $counter = $this->matched_totp_counter($secret, $code);
        $last = (int) get_user_meta($actor_id, '_wshp_2fa_last_counter', true);
        if ($counter !== false && $counter > $last) {
            update_user_meta($actor_id, '_wshp_2fa_last_counter', $counter);
            return true;
        }
        if (preg_match('/^[A-F0-9]{16}$/', $code) && $this->consume_recovery_code($actor_id, $code)) {
            $this->audit('2fa_recovery_used', 'Código de recuperación utilizado para confirmar una operación de seguridad', $actor_id);
            return true;
        }
        $this->set_2fa_admin_notice('error', 'Cambio de seguridad cancelado: introduce un código 2FA nuevo o un código de recuperación de tu propia cuenta.');
        $this->audit('2fa_management_denied', 'Confirmación adicional 2FA incorrecta', $target_user_id);
        return false;
    }

    private function user_requires_2fa($user) {
        if (!$this->get_setting('two_factor_enabled') || !($user instanceof WP_User)) {
            return false;
        }
        $enabled = (bool) get_user_meta($user->ID, '_wshp_2fa_enabled', true);
        $is_admin = in_array('administrator', (array) $user->roles, true);
        return $enabled || ($is_admin && $this->get_setting('enforce_admin_2fa'));
    }

    private function user_has_valid_2fa($user_id) {
        if (!get_user_meta($user_id, '_wshp_2fa_enabled', true)) {
            return false;
        }
        $secret = $this->read_totp_secret($user_id, '_wshp_2fa_secret');
        return strlen($secret) >= 16 && $this->base32_decode($secret) !== '';
    }

    public function totp_authentication_guard($user, $username, $password) {
        if (!$this->get_setting('two_factor_enabled') || !($user instanceof WP_User)) {
            return $user;
        }

        if (!$this->user_requires_2fa($user)) {
            return $user;
        }

        // Límite de intentos 2FA por cuenta+IP: sin esto, con la contraseña
        // robada se podría probar el código de 6 dígitos sin freno.
        $totp_key = 'wshp_totp_' . substr(hash_hmac('sha256', $user->ID . '|' . $this->client_ip(), wp_salt('auth')), 0, 32);
        $totp_state = get_transient($totp_key);
        if (is_array($totp_state) && !empty($totp_state['locked_until']) && (int) $totp_state['locked_until'] > time()) {
            $this->audit('2fa_rate_limited', 'Intentos 2FA bloqueados temporalmente por exceso de fallos', $user->ID);
            return new WP_Error('wshp_2fa_rate_limited', 'Demasiados intentos de verificación. Inténtalo de nuevo más tarde.');
        }

        $code = isset($_POST['wshp_totp']) ? sanitize_text_field(wp_unslash($_POST['wshp_totp'])) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        if ($code === '') {
            if (!$this->is_interactive_login_request()) {
                return new WP_Error('wshp_2fa_endpoint', 'Esta cuenta requiere 2FA. Inicia sesión desde la ruta segura de acceso de WordPress.');
            }
            return new WP_Error('wshp_2fa_missing', 'Introduce el código de autenticación de dos factores.');
        }

        $secret = $this->read_totp_secret($user->ID, '_wshp_2fa_secret');
        $matched_counter = $this->user_has_valid_2fa($user->ID) ? $this->matched_totp_counter($secret, $code) : false;
        if ($matched_counter !== false) {
            $last_counter = (int) get_user_meta($user->ID, '_wshp_2fa_last_counter', true);
            if ($last_counter && $matched_counter <= $last_counter) {
                $this->audit('2fa_replay_blocked', 'Se rechazó la reutilización de un código TOTP ya aceptado', $user->ID);
                return new WP_Error('wshp_2fa_replay', 'Ese código 2FA ya ha sido utilizado. Espera al siguiente código.');
            }
            update_user_meta($user->ID, '_wshp_2fa_last_counter', $matched_counter);
            delete_transient($totp_key);
            $this->two_factor_verified_user_id = (int) $user->ID;
            return $user;
        }
        if ($this->consume_recovery_code($user->ID, $code)) {
            delete_transient($totp_key);
            $this->two_factor_verified_user_id = (int) $user->ID;
            $this->audit('2fa_recovery_used', 'Se utilizó un código de recuperación 2FA', $user->ID);
            return $user;
        }
        if (!$this->user_has_valid_2fa($user->ID)) {
            $this->audit('2fa_configuration_invalid', 'La cuenta protegida no tiene un secreto TOTP válido', $user->ID);
            return new WP_Error('wshp_2fa_required', 'La cuenta requiere 2FA, pero la configuración está incompleta. Contacta con otro administrador.');
        }
        $fails = is_array($totp_state) && isset($totp_state['count']) ? (int) $totp_state['count'] + 1 : 1;
        $max = max(3, (int) $this->get_setting('totp_max_attempts'));
        $lock = max(300, (int) $this->get_setting('totp_lockout'));
        if ($fails >= $max) {
            set_transient($totp_key, array('count' => $fails, 'locked_until' => time() + $lock), $lock);
            $this->audit('2fa_rate_limited', 'Cuenta bloqueada temporalmente por fallos 2FA repetidos', $user->ID);
        } else {
            set_transient($totp_key, array('count' => $fails, 'locked_until' => 0), $lock);
        }
        $this->audit('2fa_failed', 'Código 2FA incorrecto', $user->ID);
        return new WP_Error('wshp_2fa_invalid', 'Código de autenticación incorrecto.');
    }

    private function base32_encode($data) {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        for ($i = 0, $len = strlen($data); $i < $len; $i++) {
            $bits .= str_pad(decbin(ord($data[$i])), 8, '0', STR_PAD_LEFT);
        }
        $output = '';
        foreach (str_split($bits, 5) as $chunk) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            $output .= $alphabet[bindec($chunk)];
        }
        return $output;
    }

    private function base32_decode($secret) {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $secret = strtoupper((string) preg_replace('/[^A-Z2-7]/i', '', (string) $secret));
        $bits = '';
        for ($i = 0, $len = strlen($secret); $i < $len; $i++) {
            $pos = strpos($alphabet, $secret[$i]);
            if ($pos === false) {
                return '';
            }
            $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
        }
        $output = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $output .= chr(bindec($byte));
            }
        }
        return $output;
    }

    private function totp_for_counter($secret, $counter) {
        $key = $this->base32_decode($secret);
        if ($key === '') {
            return '';
        }
        $high = (int) floor(((float) $counter) / 4294967296.0);
        $low = (int) ($counter - ($high * 4294967296.0));
        $binary_counter = pack('N2', $high, $low);
        $hash = hash_hmac('sha1', $binary_counter, $key, true);
        $offset = ord(substr($hash, -1)) & 0x0F;
        $binary = ((ord($hash[$offset]) & 0x7F) << 24)
                | ((ord($hash[$offset + 1]) & 0xFF) << 16)
                | ((ord($hash[$offset + 2]) & 0xFF) << 8)
                | (ord($hash[$offset + 3]) & 0xFF);
        return str_pad((string) ($binary % 1000000), 6, '0', STR_PAD_LEFT);
    }

    private function matched_totp_counter($secret, $code) {
        $code = (string) preg_replace('/\D+/', '', (string) $code);
        if (strlen($code) !== 6 || $secret === '') {
            return false;
        }
        $counter = (int) floor(time() / 30);
        for ($offset = -1; $offset <= 1; $offset++) {
            $candidate = $counter + $offset;
            if (hash_equals($this->totp_for_counter($secret, $candidate), $code)) {
                return $candidate;
            }
        }
        return false;
    }

    private function verify_totp($secret, $code) {
        return $this->matched_totp_counter($secret, $code) !== false;
    }

    private function generate_recovery_codes($user_id) {
        $plain = array();
        $hashed = array();
        for ($i = 0; $i < 8; $i++) {
            $code = strtoupper(bin2hex(random_bytes(8))); // 64 bits
            $plain[] = $code;
            $hashed[] = wp_hash_password($code);
        }
        update_user_meta($user_id, '_wshp_2fa_recovery', $hashed);
        $viewer_id = (int) get_current_user_id();
        if (!$viewer_id) {
            $viewer_id = (int) $user_id;
        }
        set_transient('wshp_recovery_display_' . $user_id . '_' . $viewer_id, $plain, 10 * MINUTE_IN_SECONDS);
        return $plain;
    }

    private function consume_recovery_code($user_id, $code) {
        $codes = get_user_meta($user_id, '_wshp_2fa_recovery', true);
        if (!is_array($codes)) {
            return false;
        }
        $code = strtoupper(trim((string) $code));
        foreach ($codes as $i => $hash) {
            if (wp_check_password($code, $hash)) {
                unset($codes[$i]);
                update_user_meta($user_id, '_wshp_2fa_recovery', array_values($codes));
                return true;
            }
        }
        return false;
    }

    public function render_2fa_profile($profile_user) {
        if (!current_user_can('edit_user', $profile_user->ID)) {
            return;
        }
        if (!$this->get_setting('two_factor_enabled')) {
            echo '<h2>WP Security Hardening Pro - 2FA</h2>';
            echo '<p><strong>Módulo 2FA desactivado globalmente.</strong> Puedes activarlo en Ajustes → Security Hardening → Configuración.</p>';
            return;
        }
        $enabled = (bool) get_user_meta($profile_user->ID, '_wshp_2fa_enabled', true);
        $is_self = (int) $profile_user->ID === (int) get_current_user_id();
        if (!$enabled && !$is_self) {
            echo '<h2>WP Security Hardening Pro - 2FA</h2>';
            echo '<p>2FA está desactivado para esta cuenta. Por seguridad, la activación y la clave secreta sólo puede verla y completarla el propio usuario desde su perfil.</p>';
            return;
        }
        $secret = $this->read_totp_secret($profile_user->ID, '_wshp_2fa_secret');
        if (!$secret) {
            $secret = $this->read_totp_secret($profile_user->ID, '_wshp_2fa_pending_secret');
        }
        if (!$secret) {
            $secret = $this->base32_encode(random_bytes(20));
            update_user_meta($profile_user->ID, '_wshp_2fa_pending_secret', $this->encrypt_totp_secret($secret));
        }
        $display_key = 'wshp_recovery_display_' . $profile_user->ID . '_' . get_current_user_id();
        $display_codes = get_transient($display_key);
        if (is_array($display_codes) && $display_codes) {
            delete_transient($display_key); // Mostrar una sola vez.
        }
        ?>
        <h2>WP Security Hardening Pro - 2FA</h2>
        <?php wp_nonce_field('wshp_save_2fa_' . $profile_user->ID, 'wshp_2fa_nonce'); ?>
        <table class="form-table" role="presentation">
            <tr>
                <th>Estado 2FA</th>
                <td><strong><?php echo $enabled ? 'ACTIVADO' : 'DESACTIVADO'; ?></strong></td>
            </tr>
            <?php if (!$enabled) : ?>
            <tr>
                <th><label for="wshp_2fa_enable_code">Activar 2FA</label></th>
                <td>
                    <p>1. Añade manualmente esta clave en Google Authenticator, Microsoft Authenticator, 1Password, Authy u otra app TOTP:</p>
                    <p><code style="font-size:16px;letter-spacing:1px"><?php echo esc_html($secret); ?></code></p>
                    <p>Cuenta: <code><?php echo esc_html($profile_user->user_email); ?></code> · Emisor: <code><?php echo esc_html(get_bloginfo('name')); ?></code></p>
                    <p class="description">Conserva los códigos de recuperación fuera del servidor. Rotar las claves SALT de WordPress puede requerir reconfigurar el segundo factor.</p>
                    <p>2. Introduce el código de 6 dígitos y marca expresamente la casilla para activar 2FA:</p>
                    <p><input type="text" name="wshp_2fa_enable_code" id="wshp_2fa_enable_code" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></p>
                    <label><input type="checkbox" name="wshp_2fa_enable" value="1"> Activar 2FA para esta cuenta al guardar el perfil</label>
                </td>
            </tr>
            <?php else : ?>
            <tr>
                <th>Desactivar 2FA</th>
                <td><label><input type="checkbox" name="wshp_2fa_disable" value="1"> Desactivar 2FA para esta cuenta</label></td>
            </tr>
            <tr>
                <th>Nuevos códigos de recuperación</th>
                <td><label><input type="checkbox" name="wshp_2fa_regenerate_recovery" value="1"> Invalidar los anteriores y generar 8 nuevos</label></td>
            </tr>
            <?php endif; ?>
            <?php if ($enabled) : ?>
            <tr>
                <th><label for="wshp_2fa_confirm_code">Confirmar cambios sensibles</label></th>
                <td><input type="text" name="wshp_2fa_confirm_code" id="wshp_2fa_confirm_code" autocomplete="one-time-code" maxlength="24" class="regular-text" placeholder="Código 2FA o recuperación">
                    <p class="description">Obligatorio para desactivar 2FA o regenerar códigos de recuperación. Introduce un código de tu propia cuenta, aunque estés editando a otro usuario. El código no se guarda.</p></td>
            </tr>
            <?php endif; ?>
            <?php if (is_array($display_codes) && $display_codes) : ?>
            <tr>
                <th>Códigos de recuperación</th>
                <td><p><strong>Guárdalos ahora. Esta lista sólo se muestra temporalmente.</strong></p><pre><?php echo esc_html(implode("\n", $display_codes)); ?></pre></td>
            </tr>
            <?php endif; ?>
        </table>
        <?php
    }

    public function save_2fa_profile($user_id) {
        if (!$this->get_setting('two_factor_enabled') || !current_user_can('edit_user', $user_id)) {
            return;
        }
        if (!isset($_POST['wshp_2fa_nonce']) || !wp_verify_nonce(sanitize_text_field(wp_unslash($_POST['wshp_2fa_nonce'])), 'wshp_save_2fa_' . $user_id)) {
            return;
        }

        if ((!empty($_POST['wshp_2fa_disable']) || !empty($_POST['wshp_2fa_regenerate_recovery']))
            && get_user_meta($user_id, '_wshp_2fa_enabled', true)
            && !$this->verify_2fa_management_stepup($user_id)) {
            return;
        }

        if (!empty($_POST['wshp_2fa_disable'])) {
            $target = get_userdata($user_id);
            $target_is_admin = $target instanceof WP_User && in_array('administrator', (array) $target->roles, true);
            if ($target_is_admin && $this->get_setting('enforce_admin_2fa')) {
                $this->audit('2fa_disable_blocked', 'Intento de desactivar 2FA bloqueado porque está forzado para administradores', $user_id);
                $this->set_2fa_admin_notice('error', 'No se puede desactivar 2FA para un administrador mientras esté activa la opción “Forzar 2FA para administradores”.');
                return;
            }
            delete_user_meta($user_id, '_wshp_2fa_enabled');
            delete_user_meta($user_id, '_wshp_2fa_secret');
            delete_user_meta($user_id, '_wshp_2fa_pending_secret');
            delete_user_meta($user_id, '_wshp_2fa_recovery');
            delete_user_meta($user_id, '_wshp_2fa_last_counter');
            $this->revoke_sessions_after_2fa_change($user_id);
            $this->audit('2fa_disabled', '2FA desactivado y otras sesiones revocadas', $user_id);
            return;
        }

        if (!empty($_POST['wshp_2fa_regenerate_recovery']) && get_user_meta($user_id, '_wshp_2fa_enabled', true)) {
            $this->generate_recovery_codes($user_id);
            $this->audit('2fa_recovery_regenerated', 'Códigos de recuperación regenerados', $user_id);
        }

        if (!empty($_POST['wshp_2fa_enable']) && (int) $user_id !== (int) get_current_user_id()) {
            $this->audit('2fa_enable_denied', 'Activación de 2FA para otra cuenta rechazada', $user_id);
            $this->set_2fa_admin_notice('error', '2FA sólo puede activarlo el propio usuario desde su perfil.');
            return;
        }
        if (!empty($_POST['wshp_2fa_enable'])) {
            $secret = $this->read_totp_secret($user_id, '_wshp_2fa_pending_secret');
            $code = isset($_POST['wshp_2fa_enable_code']) ? sanitize_text_field(wp_unslash($_POST['wshp_2fa_enable_code'])) : '';
            if ($secret && $this->verify_totp($secret, $code)) {
                update_user_meta($user_id, '_wshp_2fa_secret', $this->encrypt_totp_secret($secret));
                update_user_meta($user_id, '_wshp_2fa_enabled', 1);
                delete_user_meta($user_id, '_wshp_2fa_last_counter');
                delete_user_meta($user_id, '_wshp_2fa_pending_secret');
                $this->generate_recovery_codes($user_id);
                $this->revoke_sessions_after_2fa_change($user_id);
                $this->audit('2fa_enabled', '2FA activado y otras sesiones revocadas', $user_id);
                $this->set_2fa_admin_notice('success', '2FA se ha activado correctamente para el usuario.');
            } else {
                $this->set_2fa_admin_notice('error', 'El código 2FA no es válido. 2FA no se ha activado, pero los demás cambios del perfil se han guardado.');
            }
        }
    }

    public function guard_admin_role_2fa($errors, $update, $user) {
        if (!$this->get_setting('two_factor_enabled') || !$this->get_setting('enforce_admin_2fa')) {
            return;
        }
        $role = isset($user->role) ? sanitize_key((string) $user->role) : '';
        if ($role !== 'administrator') {
            return;
        }
        $user_id = !empty($user->ID) ? absint($user->ID) : 0;
        if (!$user_id || !get_user_meta($user_id, '_wshp_2fa_enabled', true)) {
            $errors->add('wshp_admin_2fa_required', 'No se puede crear o promocionar esta cuenta a administrador mientras 2FA esté forzado. Configura primero 2FA para la cuenta y después asígnale el rol de administrador.');
        }
    }

    private function set_2fa_admin_notice($type, $message) {
        $viewer_id = get_current_user_id();
        if ($viewer_id) {
            set_transient('wshp_2fa_notice_' . $viewer_id, array(
                'type' => $type === 'success' ? 'success' : 'error',
                'message' => sanitize_text_field($message),
            ), 5 * MINUTE_IN_SECONDS);
        }
    }

    public function render_2fa_admin_notice() {
        $viewer_id = get_current_user_id();
        if (!$viewer_id) {
            return;
        }
        $key = 'wshp_2fa_notice_' . $viewer_id;
        $notice = get_transient($key);
        if (!is_array($notice) || empty($notice['message'])) {
            return;
        }
        delete_transient($key);
        $class = (!empty($notice['type']) && $notice['type'] === 'success') ? 'notice notice-success is-dismissible' : 'notice notice-error is-dismissible';
        echo '<div class="' . esc_attr($class) . '"><p>' . esc_html($notice['message']) . '</p></div>';
    }

    private function all_administrators_have_2fa() {
        $admins = get_users(array('role' => 'administrator', 'fields' => 'ID'));
        if (!$admins) {
            return false;
        }
        foreach ($admins as $id) {
            if (!$this->user_has_valid_2fa($id)) {
                return false;
            }
        }
        return true;
    }

    private function revoke_sessions_after_2fa_change($user_id) {
        if (!class_exists('WP_Session_Tokens')) {
            return;
        }
        $manager = WP_Session_Tokens::get_instance($user_id);
        if ((int) $user_id === (int) get_current_user_id()) {
            $token = wp_get_session_token();
            if ($token) {
                $manager->destroy_others($token);
                return;
            }
        }
        $manager->destroy_all();
    }

    private function revoke_admin_sessions_except_current() {
        if (!class_exists('WP_Session_Tokens')) {
            return;
        }
        $current_id = (int) get_current_user_id();
        foreach ((array) get_users(array('role' => 'administrator', 'fields' => 'ID')) as $user_id) {
            $manager = WP_Session_Tokens::get_instance($user_id);
            if ((int) $user_id === $current_id) {
                $token = wp_get_session_token();
                if ($token) {
                    $manager->destroy_others($token);
                    continue;
                }
            }
            $manager->destroy_all();
        }
    }

    public function observe_auth_cookie_issuance($auth_cookie, $expire, $expiration, $user_id, $scheme, $token) {
        $user = get_userdata($user_id);
        $this->block_next_auth_cookie = false;
        if ($user instanceof WP_User && $this->user_requires_2fa($user) && (int) $this->two_factor_verified_user_id !== (int) $user_id) {
            $this->block_next_auth_cookie = true;
            $this->audit('2fa_cookie_blocked', 'Se bloqueó la emisión de una cookie de autenticación sin verificación 2FA en esta petición', $user_id);
        }
    }

    public function guard_auth_cookie_issuance($send, $expire = 0, $expiration = 0, $user_id = 0, $scheme = '', $token = '') {
        // send_auth_cookies se evalúa ANTES que la acción set_auth_cookie, así que
        // la comprobación debe hacerse aquí directamente, no con una bandera previa.
        if ($send && $user_id) {
            $user = get_userdata($user_id);
            if ($user instanceof WP_User && $this->user_requires_2fa($user)
                && (int) $this->two_factor_verified_user_id !== (int) $user_id) {
                $this->audit('2fa_cookie_blocked', 'Se bloqueó la emisión de una cookie de autenticación sin verificación 2FA en esta petición', $user_id);
                return false;
            }
        }
        return $send;
    }

    public function admin_session_expiration($expiration, $user_id, $remember) {
        $hours = (int) $this->get_setting('admin_session_hours');
        if ($hours > 0 && $user_id && user_can($user_id, 'manage_options')) {
            return min((int) $expiration, $hours * HOUR_IN_SECONDS);
        }
        return $expiration;
    }

    public function application_passwords_available($available) {
        return $this->get_setting('disable_app_passwords') ? false : $available;
    }

    public function application_passwords_for_user($available, $user) {
        if ($this->get_setting('disable_app_passwords')) {
            return false;
        }
        if ($user instanceof WP_User && $this->get_setting('two_factor_enabled')
            && ($this->user_has_valid_2fa($user->ID)
                || ($this->get_setting('enforce_admin_2fa') && in_array('administrator', (array) $user->roles, true)))) {
            // Una Application Password no pide TOTP: no debe saltarse el 2FA.
            return false;
        }
        return $available;
    }

    private function maybe_upgrade_schema() {
        $db_version = get_option(self::DB_VERSION_OPTION, '');
        if ($db_version !== self::VERSION) {
            if (get_transient('wshp_schema_upgrade_retry')) {
                return; // No ejecutar dbDelta en cada petición si la BD falla.
            }
            $this->create_tables();
            if ($this->integrity_schema_is_current()) {
                update_option(self::DB_VERSION_OPTION, self::VERSION, true);
                // Reescribir bloques .htaccess administrados con las reglas actuales
                // (1.8.1 retira Options -Indexes, que podía dar 500 en hosting compartido).
                // Los errores se auditan, nunca se silencian.
                if ($this->get_setting('protect_uploads_php')) {
                    $result = $this->apply_upload_php_protection();
                    if (is_wp_error($result)) {
                        $this->audit('uploads_protection_unavailable', $result->get_error_message());
                    }
                }
                if ($this->get_setting('protect_sensitive_files')) {
                    $result = $this->apply_sensitive_files_protection();
                    if (is_wp_error($result)) {
                        $this->audit('sensitive_protection_unavailable', $result->get_error_message());
                    }
                }
                $this->htaccess_applied_this_request = true;
            } else {
                set_transient('wshp_schema_upgrade_retry', 1, HOUR_IN_SECONDS);
            }
        }
    }

    private function integrity_schema_is_current() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_integrity';
        $exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($table)));
        if ($exists !== $table) {
            return false;
        }
        $columns = (array) $wpdb->get_col("SHOW COLUMNS FROM {$table}", 0); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        if (!(in_array('id', $columns, true) && in_array('path', $columns, true) && in_array('hash', $columns, true))) {
            return false;
        }
        $blocks = $wpdb->prefix . 'wshp_ip_blocks';
        $blocks_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($blocks)));
        if ($blocks_exists !== $blocks) {
            return false;
        }
        $block_columns = (array) $wpdb->get_col("SHOW COLUMNS FROM {$blocks}", 0); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        if (!(in_array('ip', $block_columns, true) && in_array('expires_at', $block_columns, true))) {
            return false;
        }
        $waf = $wpdb->prefix . 'wshp_waf_events';
        $waf_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($waf)));
        if ($waf_exists !== $waf) {
            return false;
        }
        $waf_columns = (array) $wpdb->get_col("SHOW COLUMNS FROM {$waf}", 0); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        return in_array('id', $waf_columns, true) && in_array('reason', $waf_columns, true) && in_array('action', $waf_columns, true);
    }

    private function create_tables() {
        $this->tables_created_this_request = true;
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $charset = $wpdb->get_charset_collate();
        $audit = $wpdb->prefix . 'wshp_audit';
        $integrity = $wpdb->prefix . 'wshp_integrity';
        $blocks = $wpdb->prefix . 'wshp_ip_blocks';
        $waf = $wpdb->prefix . 'wshp_waf_events';

        dbDelta("CREATE TABLE {$audit} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            event varchar(80) NOT NULL,
            user_id bigint(20) unsigned NOT NULL DEFAULT 0,
            ip varchar(45) NOT NULL DEFAULT '',
            details text NULL,
            meta longtext NULL,
            PRIMARY KEY  (id),
            KEY event (event),
            KEY created_at (created_at),
            KEY user_id (user_id)
        ) {$charset};");

        // Migrar instalaciones antiguas cuyo PRIMARY KEY era path(191).
        // Ese índice podía colisionar con dos rutas largas que compartieran los primeros 191 caracteres.
        $table_exists = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($integrity)));
        if ($table_exists === $integrity) {
            $columns = $wpdb->get_col("SHOW COLUMNS FROM {$integrity}", 0); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            if (!in_array('id', (array) $columns, true)) {
                $wpdb->query("ALTER TABLE {$integrity} DROP PRIMARY KEY, ADD COLUMN id bigint(20) unsigned NOT NULL AUTO_INCREMENT PRIMARY KEY FIRST"); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            }
        }

        dbDelta("CREATE TABLE {$blocks} (
            ip varchar(45) NOT NULL,
            source varchar(20) NOT NULL DEFAULT 'auto',
            reason varchar(160) NOT NULL DEFAULT '',
            created_at datetime NOT NULL,
            expires_at datetime NULL,
            PRIMARY KEY  (ip),
            KEY expires_at (expires_at)
        ) {$charset};");

        dbDelta("CREATE TABLE {$waf} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            created_at datetime NOT NULL,
            ip varchar(45) NOT NULL DEFAULT '',
            method varchar(12) NOT NULL DEFAULT '',
            path varchar(500) NOT NULL DEFAULT '',
            reason varchar(80) NOT NULL DEFAULT '',
            action varchar(20) NOT NULL DEFAULT '',
            user_agent varchar(255) NOT NULL DEFAULT '',
            PRIMARY KEY  (id),
            KEY created_at (created_at),
            KEY ip (ip),
            KEY reason (reason)
        ) {$charset};");

        dbDelta("CREATE TABLE {$integrity} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            path varchar(700) NOT NULL,
            hash char(64) NOT NULL,
            mtime bigint(20) unsigned NOT NULL DEFAULT 0,
            size bigint(20) unsigned NOT NULL DEFAULT 0,
            PRIMARY KEY  (id),
            KEY path_prefix (path(191))
        ) {$charset};");
    }

    private function maybe_send_security_alert($event, $details, $user_id = 0) {
        if (!$this->get_setting('email_alerts_enabled')) {
            return;
        }
        $important_events = array(
            'integrity_changes_detected', 'dangerous_uploads_detected', 'integrity_scan_incomplete',
            'login_account_attack_detected', '2fa_replay_blocked', '2fa_configuration_invalid',
            'admin_role_without_2fa', '2fa_management_denied',
            'user_role_changed', '2fa_disabled', 'critical_option_changed', 'ip_blocked_auto', '2fa_rate_limited', 'password_reset',
        );
        if (!in_array($event, $important_events, true)) {
            return;
        }
        $email = $this->get_setting('security_alert_email');
        if (!is_email($email)) {
            $email = get_option('admin_email');
        }
        if (!is_email($email)) {
            return;
        }
        $bucket = 'wshp_mail_' . substr(hash_hmac('sha256', $event . '|' . (int) $user_id, wp_salt('auth')), 0, 32);
        if (get_transient($bucket)) {
            return;
        }
        // Una alerta por tipo/usuario cada 6 horas: evita tormentas de correo.
        set_transient($bucket, 1, 6 * HOUR_IN_SECONDS);
        $subject = '[Seguridad WordPress] ' . sanitize_key($event);
        $message = "Sitio: " . home_url('/') . "\nEvento: " . sanitize_key($event)
            . "\nFecha UTC: " . gmdate('Y-m-d H:i:s')
            . "\nUsuario ID: " . absint($user_id)
            . "\nDescripción: " . sanitize_text_field($details)
            . "\n\nConsulta Ajustes > Security Hardening > Auditoría para revisar el contexto."
            . "\nLos cambios de integridad deben verificarse antes de aprobarlos.";
        if (!wp_mail($email, $subject, $message)) {
            delete_transient($bucket);
        }
    }

    private function should_sample_audit_event($event) {
        $global = array('hidden_login_probe', 'hidden_admin_probe');
        $per_ip = array('login_failed', 'login_blocked', '2fa_failed', '2fa_management_denied', 'ip_blocked_hit');
        if (!in_array($event, $global, true) && !in_array($event, $per_ip, true)) {
            return false;
        }
        $scope = in_array($event, $global, true) ? 'global' : $this->client_ip();
        $key = 'wshp_log_' . substr(hash_hmac('sha256', $event . '|' . $scope, wp_salt('auth')), 0, 32);
        if (get_transient($key)) {
            return true;
        }
        set_transient($key, 1, MINUTE_IN_SECONDS);
        return false;
    }

    private function audit($event, $details = '', $user_id = 0, $meta = array()) {
        $this->maybe_send_security_alert($event, $details, $user_id ?: get_current_user_id());
        if (!$this->get_setting('audit_enabled') || $this->should_sample_audit_event($event)) {
            return;
        }
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_audit';
        $wpdb->insert($table, array(
            'created_at' => current_time('mysql', true),
            'event'      => sanitize_key($event),
            'user_id'    => absint($user_id ?: get_current_user_id()),
            'ip'         => $this->client_ip(),
            'details'    => sanitize_text_field($details),
            'meta'       => $meta ? wp_json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : '',
        ), array('%s', '%s', '%d', '%s', '%s', '%s'));
    }

    public function audit_user_register($user_id) { $this->audit('user_created', 'Usuario creado', $user_id); }
    public function audit_delete_user($user_id) { $this->audit('user_deleted', 'Usuario eliminado', $user_id); }
    public function audit_set_user_role($user_id, $role, $old_roles) { $this->audit('user_role_changed', 'Rol de usuario modificado', $user_id, array('new' => $role, 'old' => $old_roles)); }
    public function enforce_admin_role_session_policy($user_id, $role, $old_roles) {
        if ($role !== 'administrator' || !$this->get_setting('two_factor_enabled') || !$this->get_setting('enforce_admin_2fa')) {
            return;
        }
        if ($this->user_has_valid_2fa($user_id)) {
            return;
        }
        if (class_exists('WP_Session_Tokens')) {
            WP_Session_Tokens::get_instance($user_id)->destroy_all();
        }
        $this->audit('admin_role_without_2fa', 'Se revocaron las sesiones de una cuenta promovida a administrador sin 2FA válido', $user_id);
    }
    public function audit_plugin_activated($plugin, $network_wide) { $this->audit('plugin_activated', 'Plugin activado', 0, array('plugin' => $plugin, 'network' => (bool) $network_wide)); }
    public function audit_plugin_deactivated($plugin, $network_wide) { $this->audit('plugin_deactivated', 'Plugin desactivado', 0, array('plugin' => $plugin, 'network' => (bool) $network_wide)); }
    public function audit_theme_switch($new_name, $new_theme, $old_theme) { $this->audit('theme_switched', 'Tema cambiado', 0, array('new' => $new_name)); }
    public function audit_upgrade($upgrader, $hook_extra) { $this->audit('software_updated', 'Actualización/instalación ejecutada', 0, $this->safe_meta($hook_extra)); }

    private function safe_meta($meta) {
        $safe = array();
        foreach ((array) $meta as $key => $value) {
            if (is_scalar($value) || is_null($value)) {
                $safe[sanitize_key($key)] = is_string($value) ? sanitize_text_field($value) : $value;
            } elseif (is_array($value)) {
                $safe[sanitize_key($key)] = array_map('sanitize_text_field', array_filter($value, 'is_scalar'));
            }
        }
        return $safe;
    }

    public function audit_password_reset($user, $new_pass) {
        $this->audit('password_reset', 'Contraseña restablecida', $user instanceof WP_User ? $user->ID : 0);
    }

    public function audit_profile_update($user_id, $old_user_data) {
        $user = get_userdata($user_id);
        if ($user instanceof WP_User && $old_user_data instanceof WP_User
            && strcasecmp((string) $user->user_email, (string) $old_user_data->user_email) !== 0) {
            $this->audit('user_email_changed', 'Correo de la cuenta modificado', $user_id);
        }
    }

    public function audit_critical_option($option, $old_value, $value) {
        $critical = array('siteurl', 'home', 'admin_email', 'users_can_register', 'default_role', 'permalink_structure', 'active_plugins', 'template', 'stylesheet');
        if (in_array($option, $critical, true)) {
            $this->audit('critical_option_changed', 'Opción crítica modificada: ' . $option, 0, array('option' => $option));
        }
    }

    private function code_roots() {
        return array(ABSPATH);
    }

    private function should_skip_integrity_directory($path) {
        $path = trailingslashit(wp_normalize_path($path));
        $skip = array(
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/uploads')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/cache')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/upgrade')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/backups')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/backup')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/ai1wm-backups')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/updraft')),
            trailingslashit(wp_normalize_path(WP_CONTENT_DIR . '/wflogs')),
        );
        foreach ($skip as $dir) {
            if (strpos($path, $dir) === 0) {
                return true;
            }
        }
        return false;
    }

    private function should_hash_file($path) {
        $normalized = wp_normalize_path($path);
        if ($this->should_skip_integrity_directory(dirname($normalized))) {
            return false;
        }
        $ext = strtolower(pathinfo($normalized, PATHINFO_EXTENSION));
        if (preg_match('/^php[0-9]*$/', $ext) || in_array($ext, array(
            'phtml', 'pht', 'phar', 'phps', 'inc', 'cgi', 'pl', 'py', 'rb', 'sh', 'bash', 'asp', 'aspx', 'jsp', 'jspx', 'cfm', 'cfml',
            'js', 'mjs', 'cjs', 'css', 'json', 'html', 'htm', 'xml', 'yml', 'yaml', 'ini', 'conf', 'htaccess'
        ), true)) {
            return true;
        }
        $base = strtolower(basename($normalized));
        return in_array($base, array('wp-config.php', '.htaccess', '.user.ini', '.env', 'composer.json', 'composer.lock'), true);
    }

    private function add_integrity_file(&$files, &$seen, $path, $limit) {
        if (count($files) >= $limit || !is_file($path) || is_link($path) || !$this->should_hash_file($path)) {
            return;
        }
        $path = wp_normalize_path($path);
        if (isset($seen[$path])) {
            return;
        }
        $size = @filesize($path);
        if ($size === false) {
            $this->integrity_read_errors++;
            return;
        }
        $hash = @hash_file('sha256', $path);
        if (!$hash) {
            $this->integrity_read_errors++;
            return;
        }
        $seen[$path] = true;
        $relative = ltrim(str_replace(wp_normalize_path(ABSPATH), '', $path), '/');
        if (strpos($path, wp_normalize_path(ABSPATH)) !== 0) {
            $relative = '../' . basename($path);
        }
        $files[$relative] = array(
            'hash' => $hash,
            'mtime' => (int) @filemtime($path),
            'size' => (int) $size,
        );
    }

    private function enumerate_integrity_files($limit = 20000, &$truncated = false) {
        $files = array();
        $truncated = false;
        $this->integrity_read_errors = 0;
        $seen = array();
        foreach ($this->code_roots() as $root) {
            if (!is_dir($root)) {
                continue;
            }
            try {
                $directory = new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS);
                $filter = new RecursiveCallbackFilterIterator($directory, function($current) {
                    if ($current->isLink()) {
                        return false;
                    }
                    if ($current->isDir() && $this->should_skip_integrity_directory($current->getPathname())) {
                        return false;
                    }
                    return true;
                });
                $iterator = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
                foreach ($iterator as $fileinfo) {
                    if (count($files) >= $limit) {
                        $truncated = true;
                        break 2;
                    }
                    if (!$fileinfo->isFile()) {
                        continue;
                    }
                    $this->add_integrity_file($files, $seen, $fileinfo->getPathname(), $limit);
                }
            } catch (Throwable $e) {
                $truncated = true;
                $this->integrity_read_errors++;
                $this->audit('integrity_error', 'Error recorriendo archivos', 0, array('message' => $e->getMessage()));
            }
        }

        // wp-config.php puede estar un nivel por encima de ABSPATH.
        foreach (array(ABSPATH . 'wp-config.php', dirname(ABSPATH) . '/wp-config.php') as $config) {
            $normalized_config = wp_normalize_path($config);
            if (is_file($config) && !isset($seen[$normalized_config]) && count($files) >= $limit) {
                $truncated = true;
                continue;
            }
            $this->add_integrity_file($files, $seen, $config, $limit);
        }

        if ($this->integrity_read_errors > 0) {
            $truncated = true;
        }
        ksort($files);
        return $files;
    }

    public function build_integrity_baseline() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_integrity';
        $truncated = false;
        $files = $this->enumerate_integrity_files(20000, $truncated);
        if ($truncated) {
            // No invalidar una línea base previa válida por un intento fallido.
            $this->audit('integrity_baseline_incomplete', 'No se creó la línea base porque se alcanzó el límite de archivos', 0, array('limit' => 20000));
            return new WP_Error('wshp_integrity_limit', 'No se pudo completar la línea base (límite de 20.000 archivos, error de lectura o error al recorrer directorios). Se conserva la línea base anterior, si existía.');
        }

        // TRUNCATE hace COMMIT implícito; usar una transacción evita destruir la
        // línea base buena si falla un INSERT a mitad de la reconstrucción.
        $transaction = $wpdb->query('START TRANSACTION');
        if ($transaction === false) {
            return new WP_Error('wshp_integrity_transaction', 'La base de datos no pudo iniciar la transacción de integridad. Se conserva la línea base anterior.');
        }
        $deleted = $wpdb->query("DELETE FROM {$table}"); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        if ($deleted === false) {
            $wpdb->query('ROLLBACK');
            return new WP_Error('wshp_integrity_db', 'No se pudo limpiar la tabla de integridad. Se conserva la línea base anterior.');
        }
        $inserted = 0;
        foreach (array_chunk($files, 500, true) as $chunk) {
            $placeholders = array();
            $values = array();
            foreach ($chunk as $path => $data) {
                $placeholders[] = '(%s, %s, %d, %d)';
                $values[] = $path;
                $values[] = $data['hash'];
                $values[] = $data['mtime'];
                $values[] = $data['size'];
            }
            $sql = "INSERT INTO {$table} (path, hash, mtime, size) VALUES " . implode(', ', $placeholders);
            $ok = $wpdb->query($wpdb->prepare($sql, $values)); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
            if ($ok !== false) {
                $inserted += (int) $ok;
            }
        }
        if ($inserted !== count($files)) {
            $wpdb->query('ROLLBACK');
            $this->audit('integrity_baseline_db_error', 'La línea base no pudo guardarse completa', 0, array('expected' => count($files), 'inserted' => $inserted));
            return new WP_Error('wshp_integrity_db', 'No se pudo guardar completa la línea base. Se conserva la anterior si existía.');
        }
        if ($wpdb->query('COMMIT') === false) {
            $wpdb->query('ROLLBACK');
            return new WP_Error('wshp_integrity_commit', 'La transacción de integridad no pudo completarse. Comprueba la base de datos antes de usar la línea base.');
        }
        update_option(self::BASELINE_OPTION, 1, false);
        update_option(self::FINDINGS_OPTION, array(), false);
        update_option(self::LAST_SCAN_OPTION, time(), false);
        $this->audit('integrity_baseline_created', 'Línea base de integridad creada', 0, array('files' => count($files)));
        return count($files);
    }

    private function is_only_managed_upload_htaccess($path) {
        if (strtolower(basename($path)) !== '.htaccess' || !is_readable($path)) {
            return false;
        }
        $contents = (string) @file_get_contents($path);
        $pattern = '~# BEGIN ' . preg_quote(self::HTACCESS_MARKER, '~') . '.*?# END ' . preg_quote(self::HTACCESS_MARKER, '~') . '~s';
        if (!preg_match($pattern, $contents)) {
            return false;
        }
        $remaining = (string) preg_replace($pattern, '', $contents);
        // Si sólo quedan espacios/comentarios vacíos, es nuestro archivo administrado.
        $remaining = (string) preg_replace('/^[\s#;]*$/m', '', (string) $remaining);
        return trim((string) $remaining) === '';
    }

    /**
     * Clasificación orientativa, no es un antivirus ni una certificación.
     * Los ficheros de protección se reconocen POR SU CONTENIDO; no se permite
     * un archivo arbitrario únicamente por llamarse index.php o .htaccess.
     */
    private function is_protective_index_php($relative, $path, $size) {
        if (strtolower(basename($relative)) !== 'index.php' || !is_numeric($size) || $size > 1024) {
            return '';
        }
        $content = @file_get_contents($path, false, null, 0, 1025);
        if (!is_string($content)) {
            return '';
        }
        // Variante habitual de WordPress y numerosos plugins.
        if (preg_match('/\A\s*<\?php\s*(?:(?:\/\/|#)\s*Silence is golden\.?|\/\*\s*Silence is golden\.?\s*\*\/)\s*(?:\?>\s*)?\z/i', $content)) {
            return 'Archivo índice de protección «Silence is golden» (contenido completo reconocido).';
        }
        // Variante de WPForms: sólo dos cabeceras 404, sin instrucciones adicionales.
        // Se permite cualquier subcarpeta wpforms/, pero nunca se confía sólo en la ruta.
        if (preg_match('~\A\s*<\?php\s*header\s*\(\s*\$_SERVER\s*\[\s*[\x27\x22]SERVER_PROTOCOL[\x27\x22]\s*\]\s*\.\s*[\x27\x22]\s404\sNot\sFound[\x27\x22]\s*\)\s*;\s*header\s*\(\s*[\x27\x22]Status:\s404\sNot\sFound[\x27\x22]\s*\)\s*;\s*(?:\?>\s*)?\z~i', $content)) {
            return 'Archivo índice de protección que devuelve HTTP 404 (contenido completo reconocido).';
        }
        return '';
    }

    /**
     * Analiza directivas activas de .htaccess. No considera peligroso "SetHandler none"
     * ni "RemoveHandler"; son medidas de endurecimiento, no de ejecución.
     * Ninguna clasificación asegura que Apache/LiteSpeed obedezca las reglas.
     */
    private function classify_upload_htaccess($path, $relative) {
        $size = @filesize($path);
        if (!is_numeric($size) || $size > 32768) {
            return array('revisar', 'No se puede verificar completamente el archivo .htaccess (tamaño o lectura).');
        }
        $raw = @file_get_contents($path, false, null, 0, 32769);
        if (!is_string($raw)) {
            return array('revisar', 'No se ha podido leer el contenido de .htaccess.');
        }
        $active = (string) preg_replace('/^\s*#.*$/m', '', str_replace("\r", '', $raw));
        $active = trim((string) $active);
        if ($active === '') {
            return array('revisar', 'Archivo vacío o sólo con comentarios: comprobar su procedencia.');
        }
        // Detectar activación explícita de scripts, incluso dentro de un archivo con
        // el marcador BEGIN WPForms. Los marcadores NO son una prueba de legitimidad.
        if (preg_match('~(?mi)^\s*(?:AddHandler\s+[^\r\n]*(?:php|phtml|cgi|python|\.py)|AddType\s+[^\r\n]*(?:x-httpd-php|application/php)|SetHandler\s+(?!(?:none|default-handler)\s*$)\S+|ForceType\s+[^\r\n]*(?:php|cgi)|php_flag\s+engine\s+on\b|php_(?:value|flag)\s+(?:auto_prepend_file|auto_append_file|allow_url_include)\b|Options\s+[^\r\n]*\+?ExecCGI\b)~', $active)) {
            return array('peligroso', 'Contiene una directiva capaz de habilitar ejecución de scripts o cargar PHP automáticamente.');
        }
        // Se reconocen solo directivas restrictivas conocidas. Una combinación de
        // reglas de bloqueo y reglas desconocidas se queda en REVISAR.
        $lines = preg_split('/\n/', $active);
        if ($lines === false) {
            return array('revisar', 'No se han podido analizar las directivas de .htaccess.');
        }
        $protective = false;
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            if (preg_match('~^(?:</?(?:Files|FilesMatch|IfModule)\b[^>]*>|Order\s+(?:deny,allow|allow,deny)|Header\s+(?:always\s+)?set\s+X-Robots-Tag\s+"?noindex"?|RewriteEngine\s+On)\s*$~i', $line)) {
                continue;
            }
            if (preg_match('~^(?:Deny\s+from\s+all|Require\s+all\s+denied|Options\s+-Indexes|SetHandler\s+(?:none|default-handler)|RemoveHandler\s+\.[a-z0-9.\s]+|RemoveType\s+\.[a-z0-9.\s]+|php_flag\s+engine\s+off)\s*$~i', $line)) {
                $protective = true;
                continue;
            }
            // Bloqueo explícito por reescritura (no aceptar reglas con destino externo).
            if (preg_match('~^RewriteRule\s+\S+\s+-\s+\[[^\]]*\bF\b[^\]]*\]\s*$~i', $line)) {
                $protective = true;
                continue;
            }
            return array('revisar', 'Contiene reglas adicionales no reconocidas como exclusivamente protectoras; revisar las directivas.');
        }
        if ($protective) {
            return array('protegido', 'Directivas restrictivas reconocidas; comprobar también que el servidor las aplique.');
        }
        return array('revisar', 'No se identificaron reglas de bloqueo suficientes para considerarlo protector.');
    }

    private function suspicious_script_upload_reason($path, $size) {
        if (!is_numeric($size) || $size > 131072 || $size < 1) {
            return '';
        }
        $raw = @file_get_contents($path, false, null, 0, 131073);
        if (!is_string($raw)) {
            return '';
        }
        // Heurísticas conservadoras; no se ejecuta ni se interpreta el archivo.
        if (preg_match('/\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(/i', $raw)) {
            return 'Patrón de ejecución de contenido ofuscado (eval/assert con decodificación).';
        }
        if (preg_match('/\b(?:eval|assert)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b/i', $raw)) {
            return 'Ejecución directa de datos procedentes de una petición HTTP.';
        }
        if (preg_match('/\b(?:shell_exec|passthru|proc_open|popen|system)\s*\(/i', $raw)) {
            return 'Llamada a ejecución de comandos del sistema dentro de uploads.';
        }
        return '';
    }

    private function classify_upload_candidate($path, $relative, $fileinfo) {
        $name = basename($relative);
        $lower = strtolower($name);
        $is_link = $fileinfo->isLink();
        $status = '';
        $reason = '';
        $kind = '';
        $size = $is_link ? false : @filesize($path);

        if ($is_link) {
            $status = 'revisar';
            $kind = 'Enlace simbólico';
            $reason = 'Enlace simbólico en uploads: no se sigue ni se inspecciona su destino; comprobar su procedencia.';
        } elseif (in_array($lower, array('.env', '.env.local', '.env.production', '.env.development', '.env.backup'), true)
            || preg_match('/^\.env\./i', $lower)) {
            $status = 'peligroso';
            $reason = 'Posible exposición de secretos o credenciales dentro de uploads.';
            $kind = 'Configuración confidencial';
        } elseif ($lower === '.htaccess') {
            // Nunca omitir un .htaccess sólo porque incluya nuestros marcadores:
            // un atacante con acceso de escritura podría insertar reglas dentro.
            list($status, $reason) = $this->classify_upload_htaccess($path, $relative);
            $kind = 'Configuración de servidor';
        } elseif ($lower === '.user.ini' || $lower === 'web.config') {
            $status = 'revisar';
            $reason = 'Archivo de configuración de servidor o PHP: comprobar legitimidad.';
            $kind = 'Configuración de servidor';
            if ($lower === '.user.ini' && is_numeric($size) && $size <= 32768) {
                $content = @file_get_contents($path, false, null, 0, 32769);
                if (is_string($content) && preg_match('/^\s*auto_(?:prepend|append)_file\s*=/im', $content)) {
                    $status = 'peligroso';
                    $reason = 'Configura carga automática de scripts PHP: revisión urgente.';
                }
            }
        } elseif ($this->filename_is_dangerous($name)) {
            $kind = 'Archivo ejecutable o extensión sospechosa';
            $status = 'revisar';
            $reason = 'Extensión ejecutable o nombre inusual dentro de uploads; confirmar origen y si el servidor lo ejecuta.';
            if (preg_match('/\.(?:exe|com|bat|cmd|dll|so)$/i', $lower)) {
                $kind = 'Binario o comando';
                $reason = 'Binario o comando poco habitual dentro de uploads.';
            } elseif (preg_match('/\.(?:php\d*|phtml|pht|phar|phps|cgi|shtml|shtm|asp|aspx|jsp|jspx|cfm|cfml)\.[a-z0-9]+$/i', $lower)) {
                // Doble extensión ejecutable (shell.php.jpg): PELIGROSO por el
                // nombre e inspeccionando el contenido, aunque la extensión
                // final parezca inocente. (Antes esta rama era inalcanzable.)
                $status = 'peligroso';
                $kind = 'Doble extensión con script oculto';
                $reason = 'Doble extensión con script oculto en el nombre; riesgo de evasión de filtros de subida.';
                $suspicious = $this->suspicious_script_upload_reason($path, $size);
                if ($suspicious !== '') {
                    $reason = $suspicious;
                } elseif (is_numeric($size) && $size > 0 && $size <= 2097152) {
                    $head = @file_get_contents($path, false, null, 0, 65536);
                    if (is_string($head) && preg_match('/<\?(?:php|=)/i', $head)) {
                        $reason = 'Doble extensión con código PHP en el contenido; webshell probable.';
                    }
                }
            } elseif (preg_match('/\.(?:php\d*|phtml|pht|phar|inc|cgi|pl|py|rb|sh|bash)$/i', $lower)) {
                // No confundir con archivos protectores index.php reconocidos.
                $guard = $this->is_protective_index_php($relative, $path, $size);
                if ($guard !== '') {
                    $status = 'protegido';
                    $kind = 'Archivo índice de protección';
                    $reason = $guard;
                } else {
                    $suspicious = $this->suspicious_script_upload_reason($path, $size);
                    if ($suspicious !== '') {
                        $status = 'peligroso';
                        $reason = $suspicious;
                    }
                }
            }
        }

        if ($status === '' && !$is_link && is_numeric($size) && $size > 0 && $size <= 2097152) {
            // Contenido ejecutable disfrazado con extensión inocente (p. ej. shell.jpg).
            // Imágenes raster conocidas: sólo cabecera mínima (8 KB), no 64 KB
            // por archivo, para que bibliotecas grandes no agoten el escaneo.
            // SVG/HTML/texto/desconocidos sí se inspeccionan hasta 64 KB.
            $is_raster = (bool) preg_match('/\.(?:jpe?g|png|gif|webp|avif|bmp|ico|tiff?)$/i', $lower);
            $head = @file_get_contents($path, false, null, 0, $is_raster ? 8192 : 65536);
            if (is_string($head) && preg_match('/<\?(?:php|=)/i', $head)) {
                $status = 'peligroso';
                $kind = 'Código PHP disfrazado';
                $reason = 'El contenido incluye código PHP aunque la extensión no es de script.';
            } elseif (is_string($head) && preg_match('/<\s*(?:script|iframe|svg)[\s>]/i', $head)
                && preg_match('/\.(?:svg|svgz|html|htm|xhtml)$/i', $lower)) {
                $status = 'revisar';
                $kind = 'SVG/HTML con script';
                $reason = 'Archivo SVG/HTML con script o iframe: riesgo XSS si se sirve desde tu dominio.';
            }
        }
        if ($status === '') {
            return null;
        }
        $risk = array('protegido' => 'bajo', 'revisar' => 'medio', 'peligroso' => 'alto')[$status];
        $mtime = $is_link ? false : @filemtime($path);
        $sha256 = '';
        // Huella opcional para análisis forense: nunca hash de enlaces ni archivos grandes.
        if (!$is_link && is_numeric($size) && $size <= 1048576 && is_readable($path)) {
            $digest = @hash_file('sha256', $path);
            $sha256 = is_string($digest) ? $digest : '';
        }
        return array(
            'path' => $relative,
            'status' => $status,
            'risk' => $risk,
            'kind' => $kind,
            'reason' => $reason,
            'size' => is_numeric($size) ? (int) $size : null,
            'mtime' => is_numeric($mtime) ? (int) $mtime : null,
            'sha256' => $sha256,
        );
    }

    private function scan_uploads_for_dangerous_files($entry_limit = 50000) {
        // false evita crear nuevos subdirectorios cuando sólo se inspeccionan archivos.
        $upload = wp_upload_dir(null, false);
        $result = array(
            'items' => array(), 'files' => array(), 'dangerous_count' => 0,
            'risk_counts' => array('alto' => 0, 'medio' => 0, 'bajo' => 0),
            'status_counts' => array('peligroso' => 0, 'revisar' => 0, 'protegido' => 0),
            'rules_version' => self::VERSION,
            'scanned' => 0, 'display_limit' => 200, 'entry_limit' => $entry_limit,
            'truncated' => false, 'error' => '', 'basedir' => '', 'time' => time(),
        );
        if (!empty($upload['error']) || empty($upload['basedir']) || !is_dir($upload['basedir'])) {
            $result['error'] = 'No se puede localizar el directorio uploads.';
            return $result;
        }
        $base = trailingslashit(wp_normalize_path($upload['basedir']));
        $result['basedir'] = rtrim($base, '/');
        $started = microtime(true);
        try {
            $directory = new RecursiveDirectoryIterator($upload['basedir'], FilesystemIterator::SKIP_DOTS);
            $filter = new RecursiveCallbackFilterIterator($directory, function($entry) {
                // Nunca seguir enlaces simbólicos fuera del árbol escaneado.
                return !$entry->isLink() || !$entry->isDir();
            });
            $iterator = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
            foreach ($iterator as $fileinfo) {
                // Un symlink a directorio queda fuera del recorrido por seguridad.
                if (!$fileinfo->isFile() && !$fileinfo->isLink()) {
                    continue;
                }
                if ($result['scanned'] >= $entry_limit || microtime(true) - $started >= 12) {
                    $result['truncated'] = true;
                    break;
                }
                $result['scanned']++;
                $path = wp_normalize_path($fileinfo->getPathname());
                if (strpos($path, $base) !== 0) {
                    $result['error'] = 'Se encontró una ruta fuera del directorio esperado; análisis incompleto.';
                    $result['truncated'] = true;
                    break;
                }
                $relative = substr($path, strlen($base));
                $item = $this->classify_upload_candidate($path, $relative, $fileinfo);
                if ($item === null) {
                    continue;
                }
                $result['dangerous_count']++;
                $result['risk_counts'][$item['risk']]++;
                $result['status_counts'][$item['status']]++;
                if (count($result['items']) < $result['display_limit']) {
                    $result['items'][] = $item;
                } else {
                    // Si hay más de 200 coincidencias, nunca ocultar un riesgo alto
                    // porque se descubrieron primero muchos index.php benignos.
                    $priority = array('alto' => 3, 'medio' => 2, 'bajo' => 1);
                    $lowest_index = 0;
                    foreach ($result['items'] as $i => $saved_item) {
                        if ($priority[$saved_item['risk']] < $priority[$result['items'][$lowest_index]['risk']]) {
                            $lowest_index = $i;
                        }
                    }
                    if ($priority[$item['risk']] > $priority[$result['items'][$lowest_index]['risk']]) {
                        $result['items'][$lowest_index] = $item;
                    }
                }
            }
        } catch (Throwable $e) {
            // No persistir rutas completas de las excepciones en un informe o correo.
            $result['error'] = 'Error de lectura o recorrido del sistema de archivos.';
            $result['truncated'] = true;
        }
        usort($result['items'], function($a, $b) {
            $rank = array('alto' => 0, 'medio' => 1, 'bajo' => 2);
            $a_rank = isset($rank[$a['risk']]) ? $rank[$a['risk']] : 9;
            $b_rank = isset($rank[$b['risk']]) ? $rank[$b['risk']] : 9;
            return $a_rank === $b_rank ? strcmp($a['path'], $b['path']) : ($a_rank <=> $b_rank);
        });
        $result['files'] = array_column($result['items'], 'path');
        return $result;
    }

    /** Persistir el último análisis, incluso sin línea base de integridad. */
    private function run_uploads_security_scan($source = 'manual') {
        if (get_transient(self::UPLOADS_SCAN_LOCK)) {
            return new WP_Error('wshp_uploads_scan_busy', 'Ya se está ejecutando una revisión de uploads. Reinténtalo después.');
        }
        set_transient(self::UPLOADS_SCAN_LOCK, 1, 3 * MINUTE_IN_SECONDS);
        try {
            $result = $this->scan_uploads_for_dangerous_files();
            $result['source'] = sanitize_key($source);
            update_option(self::UPLOADS_REPORT_OPTION, $result, false);
            if ($result['risk_counts']['alto'] + $result['risk_counts']['medio'] > 0) {
                $this->audit('dangerous_uploads_detected', 'Se detectaron archivos potencialmente ejecutables o de configuración dentro de uploads', 0, array(
                    'count' => $result['dangerous_count'], 'alto' => $result['risk_counts']['alto'],
                    'medio' => $result['risk_counts']['medio'], 'bajo' => $result['risk_counts']['bajo'],
                    'incomplete' => (bool) ($result['truncated'] || $result['error']),
                ));
            } elseif ($result['risk_counts']['bajo'] > 0) {
                $this->audit('uploads_low_risk_files', 'Sólo se encontraron archivos protectores reconocidos dentro de uploads', 0, array('count' => $result['risk_counts']['bajo']));
            }
            if ($result['truncated'] || $result['error']) {
                $this->audit('uploads_scan_incomplete', 'La revisión de uploads no pudo completarse', 0, array('scanned' => $result['scanned'], 'source' => $source));
            }
            return $result;
        } finally {
            delete_transient(self::UPLOADS_SCAN_LOCK);
        }
    }

    public function run_integrity_scan() {
        if (!get_option(self::BASELINE_OPTION)) {
            return array('error' => 'No existe línea base.');
        }
        if (get_transient('wshp_integrity_scan_running')) {
            return array('error' => 'Ya se está ejecutando un escaneo de integridad.');
        }
        set_transient('wshp_integrity_scan_running', 1, 10 * MINUTE_IN_SECONDS);
        try {
            return $this->run_integrity_scan_locked();
        } finally {
            delete_transient('wshp_integrity_scan_running');
        }
    }

    private function run_integrity_scan_locked() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_integrity';
        $baseline_rows = $wpdb->get_results("SELECT path, hash, mtime, size FROM {$table}", ARRAY_A); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        $baseline = array();
        foreach ((array) $baseline_rows as $row) {
            $baseline[$row['path']] = $row;
        }
        $truncated = false;
        $current = $this->enumerate_integrity_files(20000, $truncated);
        $uploads_scan = $this->run_uploads_security_scan('integrity');
        if (is_wp_error($uploads_scan)) {
            $uploads_scan = array('items' => array(), 'files' => array(), 'dangerous_count' => 0, 'scanned' => 0, 'truncated' => true, 'error' => $uploads_scan->get_error_message());
        }
        $changed = array();
        $new = array();
        $deleted = array();

        foreach ($current as $path => $data) {
            if (!isset($baseline[$path])) {
                $new[] = $path;
            } elseif (!hash_equals($baseline[$path]['hash'], $data['hash'])) {
                $changed[] = $path;
            }
        }
        foreach ($baseline as $path => $data) {
            if (!isset($current[$path])) {
                $deleted[] = $path;
            }
        }

        $findings = array(
            'changed' => array_slice($changed, 0, 500),
            'new'     => array_slice($new, 0, 500),
            'deleted' => array_slice($deleted, 0, 500),
            'counts'  => array('changed' => count($changed), 'new' => count($new), 'deleted' => count($deleted)),
            'scanned' => count($current),
            'time'    => time(),
            'truncated' => (bool) $truncated,
            'read_errors' => absint($this->integrity_read_errors),
            'dangerous_uploads' => isset($uploads_scan['items']) ? array_values(array_map(function($item) { return $item['path']; }, array_filter((array) $uploads_scan['items'], function($item) { return isset($item['risk']) && $item['risk'] !== 'bajo'; }))) : array(),
            'dangerous_uploads_count' => isset($uploads_scan['risk_counts']) ? absint($uploads_scan['risk_counts']['alto'] + $uploads_scan['risk_counts']['medio']) : 0,
            'uploads_rules_version' => isset($uploads_scan['rules_version']) ? $uploads_scan['rules_version'] : '',
            'uploads_scanned' => isset($uploads_scan['scanned']) ? absint($uploads_scan['scanned']) : 0,
            'uploads_risk_counts' => isset($uploads_scan['risk_counts']) ? $uploads_scan['risk_counts'] : array(),
            'uploads_truncated' => !empty($uploads_scan['truncated']),
            'uploads_error' => !empty($uploads_scan['error']) ? sanitize_text_field($uploads_scan['error']) : '',
        );
        update_option(self::FINDINGS_OPTION, $findings, false);
        update_option(self::LAST_SCAN_OPTION, time(), false);
        if ($truncated || !empty($findings['uploads_truncated']) || !empty($findings['uploads_error'])) {
            $this->audit('integrity_scan_incomplete', 'Escaneo de integridad incompleto', 0, array('code_limit' => 20000, 'code_scanned' => count($current), 'uploads_scanned' => $findings['uploads_scanned'], 'uploads_error' => $findings['uploads_error']));
        } elseif ($changed || $new || $deleted) {
            $this->audit('integrity_changes_detected', 'Cambios de integridad detectados', 0, $findings['counts']);
        } elseif (!empty($findings['uploads_risk_counts']['alto']) || !empty($findings['uploads_risk_counts']['medio'])) {
            $this->audit('integrity_security_findings', 'El código no presenta cambios respecto a la línea base, pero hay archivos de uploads que requieren revisión', 0, array('dangerous_uploads' => $findings['dangerous_uploads_count']));
        } else {
            $this->audit('integrity_scan_clean', 'Escaneo de integridad sin cambios ni archivos de riesgo alto/medio detectados en uploads', 0, array('files' => count($current)));
        }
        return $findings;
    }

    private function remove_managed_htaccess_rules($file, $marker) {
        if (!is_file($file)) {
            return true;
        }
        if (!is_writable($file)) {
            return new WP_Error('wshp_htaccess_unwritable', 'El archivo .htaccess no es escribible.');
        }
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        return insert_with_markers($file, $marker, array()) ? true : new WP_Error('wshp_htaccess_remove', 'No se ha podido retirar la regla administrada del .htaccess.');
    }

    private function htaccess_runtime_supported() {
        $server = isset($_SERVER['SERVER_SOFTWARE']) ? strtolower((string) $_SERVER['SERVER_SOFTWARE']) : '';
        if ($server === '') {
            return null;
        }
        if (strpos($server, 'apache') !== false || strpos($server, 'litespeed') !== false) {
            return true;
        }
        foreach (array('nginx', 'openresty', 'microsoft-iis', 'caddy') as $non_htaccess_server) {
            if (strpos($server, $non_htaccess_server) !== false) {
                return false;
            }
        }
        return null;
    }

    public function apply_upload_php_protection() {
        if ($this->htaccess_runtime_supported() === false) {
            return new WP_Error('wshp_nginx_uploads', 'El servidor detectado no interpreta .htaccess. Debes bloquear la ejecución de scripts en uploads desde la configuración del servidor.');
        }
        $upload = wp_upload_dir();
        if (!empty($upload['error']) || empty($upload['basedir'])) {
            return new WP_Error('wshp_upload_dir', 'No se ha podido localizar uploads.');
        }
        $file = trailingslashit($upload['basedir']) . '.htaccess';
        // Sin «Options -Indexes»: en hosting compartido sin permiso Options da 500.
        $rules = array(
            '<FilesMatch "(?i)\\.(?:php[0-9]*|phtml|pht|phar|phps|inc|cgi|pl|py|rb|sh|bash|shtml|shtm|asp|aspx|jsp|jspx|cfm|cfml)$">',
            '<IfModule mod_authz_core.c>',
            'Require all denied',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            'Order Allow,Deny',
            'Deny from all',
            '</IfModule>',
            '</FilesMatch>',
        );
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        $ok = insert_with_markers($file, self::HTACCESS_MARKER, $rules);
        if ($ok) {
            $this->audit('uploads_php_protected', 'Protección PHP aplicada en uploads');
            return true;
        }
        return new WP_Error('wshp_htaccess_write', 'No se ha podido escribir el .htaccess de uploads.');
    }

    public function apply_sensitive_files_protection() {
        if ($this->htaccess_runtime_supported() === false) {
            return new WP_Error('wshp_nginx_sensitive', 'El servidor detectado no interpreta .htaccess. Debes proteger los archivos sensibles desde la configuración del servidor.');
        }
        $file = ABSPATH . '.htaccess';
        if (!is_file($file) && !is_writable(ABSPATH)) {
            return new WP_Error('wshp_root_htaccess_unwritable', 'No se puede crear .htaccess en la raíz.');
        }
        if (is_file($file) && !is_writable($file)) {
            return new WP_Error('wshp_root_htaccess_unwritable', 'El .htaccess raíz no es escribible.');
        }

        $rules = array(
            '<FilesMatch "(?i)(^\\.env(?:\\..*)?$|^wp-config\\.php(?:[.~].*)?$|^debug\\.log$|^error_log$|^php_errorlog$|^\\.user\\.ini$|^\\.htpasswd$|^composer\\.(?:json|lock)$|^phpunit\\.xml(?:\\.dist)?$|^readme\\.html$|^license\\.txt$|\\.(?:sql|bak|backup|old|orig|save|swp|tmp|copy)$)">',
            '<IfModule mod_authz_core.c>',
            'Require all denied',
            '</IfModule>',
            '<IfModule !mod_authz_core.c>',
            'Order Allow,Deny',
            'Deny from all',
            '</IfModule>',
            '</FilesMatch>',
            '<IfModule mod_rewrite.c>',
            'RewriteEngine On',
            'RewriteRule "(^|/)\\.(?:git|svn|hg)(?:/|$)" - [F,L,NC]',
            '</IfModule>',
        );
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        $ok = insert_with_markers($file, self::ROOT_HTACCESS_MARKER, $rules);
        if ($ok) {
            $this->audit('sensitive_files_protected', 'Protección de archivos sensibles aplicada');
            return true;
        }
        return new WP_Error('wshp_root_htaccess_write', 'No se ha podido escribir la protección de archivos sensibles.');
    }

    private function sensitive_files_protection_status() {
        $runtime = $this->htaccess_runtime_supported();
        if ($runtime === false) {
            return array(false, 'El servidor detectado no usa .htaccess. Configura el bloqueo de archivos sensibles directamente en el servidor.');
        }

        $outside_config = dirname(ABSPATH) . '/wp-config.php';
        if (!is_file(ABSPATH . 'wp-config.php') && is_file($outside_config)) {
            return array(false, 'wp-config.php está un nivel por encima de ABSPATH y no queda cubierto por el .htaccess de WordPress. Debe protegerse en el servidor o en el directorio padre.');
        }

        $file = ABSPATH . '.htaccess';
        if (!is_file($file)) {
            return array(false, 'No existe .htaccess raíz. La protección debe confirmarse en el servidor.');
        }
        $contents = @file_get_contents($file);
        $marker_ok = $contents !== false && strpos($contents, '# BEGIN ' . self::ROOT_HTACCESS_MARKER) !== false;
        $rule_ok = $contents !== false && strpos($contents, 'wp-config\.php') !== false && strpos($contents, '\.(?:git|svn|hg)') !== false && strpos($contents, 'Require all denied') !== false;
        if ($marker_ok && $rule_ok) {
            return array($runtime === true, $runtime === true ? 'Regla administrada instalada en Apache/LiteSpeed; confirma que AllowOverride permite estas directivas.' : 'Regla instalada, pero no se puede confirmar si el servidor interpreta .htaccess.');
        }
        return array(false, 'La regla administrada para archivos sensibles falta o está incompleta.');
    }

    private function upload_protection_status() {
        $runtime = $this->htaccess_runtime_supported();
        if ($runtime === false) {
            return array(false, 'El servidor detectado no usa .htaccess. Debes bloquear la ejecución de scripts en uploads directamente en el servidor.');
        }

        $upload = wp_upload_dir();
        if (!empty($upload['error']) || empty($upload['basedir'])) {
            return array(false, 'No se puede localizar uploads.');
        }
        $file = trailingslashit($upload['basedir']) . '.htaccess';
        if (!is_file($file)) {
            return array(false, 'No existe .htaccess en uploads. La protección debe confirmarse en el servidor.');
        }
        $contents = @file_get_contents($file);
        $marker_ok = $contents !== false && strpos($contents, '# BEGIN ' . self::HTACCESS_MARKER) !== false;
        $rule_ok = $contents !== false && strpos($contents, 'FilesMatch') !== false && strpos($contents, 'php[0-9]*') !== false && strpos($contents, 'Require all denied') !== false;
        if ($marker_ok && $rule_ok) {
            return array($runtime === true, $runtime === true ? 'Regla administrada instalada en Apache/LiteSpeed; confirma que AllowOverride permite estas directivas.' : 'Regla instalada, pero no se puede confirmar si el servidor interpreta .htaccess.');
        }
        return array(false, 'El .htaccess de uploads no contiene una regla completa y verificable del plugin.');
    }

    public function daily_maintenance() {
        if ($this->get_setting('integrity_enabled')) {
            if (get_option(self::BASELINE_OPTION)) {
                $this->run_integrity_scan();
            } else {
                $this->run_uploads_security_scan('cron');
            }
        }
        $this->cleanup_audit_log();
        $this->cleanup_expired_ip_bans();
        $this->cleanup_waf_events();
    }

    private function cleanup_waf_events() {
        global $wpdb;
        $days = max(1, absint($this->get_setting('waf_log_retention_days')));
        $table = $wpdb->prefix . 'wshp_waf_events';
        $cutoff = gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE created_at < %s", $cutoff)); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    }

    private function cleanup_audit_log() {
        global $wpdb;
        $days = absint($this->get_setting('audit_retention_days'));
        $table = $wpdb->prefix . 'wshp_audit';
        $cutoff = gmdate('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
        $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE created_at < %s", $cutoff)); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
    }

    public function admin_menu() {
        add_options_page(
            'WP Security Hardening Pro',
            'Security Hardening',
            'manage_options',
            'wshp-meridianset',
            array($this, 'render_admin_page')
        );
    }

    private function status_row($label, $ok, $detail) {
        echo '<tr><td><strong>' . esc_html($label) . '</strong></td><td>';
        if ($ok === 'info') {
            echo '<span style="color:#646970;font-weight:700">INFORMATIVO</span>';
        } else {
            echo $ok ? '<span style="color:#008a20;font-weight:700">OK</span>' : '<span style="color:#b32d2e;font-weight:700">REVISAR</span>';
        }
        echo '</td><td>' . esc_html($detail) . '</td></tr>';
    }

    private function software_update_diagnostic() {
        $core = get_site_transient('update_core');
        $plugins = get_site_transient('update_plugins');
        $themes = get_site_transient('update_themes');
        $core_pending = 0;
        if (is_object($core) && !empty($core->updates) && is_array($core->updates)) {
            foreach ($core->updates as $item) {
                if (is_object($item) && isset($item->response) && $item->response === 'upgrade') {
                    $core_pending++;
                    break;
                }
            }
        }
        $plugins_pending = is_object($plugins) && isset($plugins->response) && is_array($plugins->response) ? count($plugins->response) : 0;
        $themes_pending = is_object($themes) && isset($themes->response) && is_array($themes->response) ? count($themes->response) : 0;
        $fresh = is_object($core) && is_object($plugins) && is_object($themes);
        $pending = $core_pending + $plugins_pending + $themes_pending;
        return array('Actualizaciones disponibles', $fresh && !$pending,
            !$fresh ? 'No hay información reciente de todas las actualizaciones. Revisa Escritorio > Actualizaciones.'
            : ($pending ? 'Pendientes según WordPress: núcleo ' . $core_pending . ', plugins ' . $plugins_pending . ', temas ' . $themes_pending . '. No se instalan automáticamente.'
            : 'No aparecen actualizaciones pendientes en las cachés de WordPress.'));
    }

    private function diagnostics() {
        list($upload_ok, $upload_detail) = $this->upload_protection_status();
        list($sensitive_ok, $sensitive_detail) = $this->sensitive_files_protection_status();
        $debug = defined('WP_DEBUG') && WP_DEBUG;
        $admins_ok = $this->all_administrators_have_2fa();
        $slug_setting_enabled = (bool) $this->get_setting('custom_login_enabled');
        $slug_conflict = $slug_setting_enabled && $this->login_slug_conflicts($this->custom_login_slug());
        $proxy_header = !empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !empty($_SERVER['HTTP_CF_CONNECTING_IP']) || !empty($_SERVER['HTTP_X_REAL_IP']);
        $app_passwords_protected = (bool) $this->get_setting('disable_app_passwords') || (bool) $this->get_setting('enforce_admin_2fa');
        $app_passwords_detail = $this->get_setting('disable_app_passwords') ? 'Desactivadas globalmente.' : ($this->get_setting('enforce_admin_2fa') ? 'Permitidas para otros usuarios, pero desactivadas para administradores mientras 2FA esté forzado.' : 'Permitidas. Mantener así sólo si alguna integración las utiliza.');
        $schema_ok = $this->integrity_schema_is_current();
        return array(
            array('HTTPS', is_ssl(), is_ssl() ? 'WordPress detecta HTTPS.' : 'WordPress no detecta HTTPS.'),
            array('Ruta de acceso', !$slug_setting_enabled ? 'info' : !$slug_conflict, $slug_setting_enabled ? ($slug_conflict ? 'La ruta configurada entra en conflicto; por seguridad el plugin deja wp-login.php accesible hasta corregirla.' : 'Activa: ' . $this->custom_login_url()) : 'Desactivada. wp-login.php sigue siendo accesible.'),
            array('Bloqueo automático IP', $this->get_setting('auto_ip_block_enabled') ? true : 'info', $this->get_setting('auto_ip_block_enabled') ? 'Activado para intentos reiterados en rutas ocultas y fuerza bruta de contraseña (cuando su protección está habilitada).' : 'Desactivado por defecto para evitar falsos bloqueos con CDN/proxy. Actívalo después de verificar REMOTE_ADDR; el rate limiting del login sigue funcionando.'),
            array('IP / proxy', !$proxy_header, $proxy_header ? 'Se detectan cabeceras de proxy/CDN. El rate limiting usa REMOTE_ADDR salvo ajuste explícito mediante wshp_client_ip; verifica que REMOTE_ADDR sea la IP real del visitante.' : 'No se detectan cabeceras de proxy comunes.'),
            array('WP_DEBUG', !$debug, $debug ? 'WP_DEBUG está activo.' : 'WP_DEBUG no está activo.'),
            array('PHP en uploads', $upload_ok, $upload_detail),
            array('Archivos sensibles', $sensitive_ok, $sensitive_detail),
            array('Módulo 2FA', (bool) $this->get_setting('two_factor_enabled'), $this->get_setting('two_factor_enabled') ? '2FA disponible.' : '2FA desactivado globalmente.'),
            array('Claves 2FA cifradas', $this->totp_encryption_available(), $this->totp_encryption_available() ? 'AES-256-GCM disponible; las claves antiguas se migran en su siguiente uso.' : 'OpenSSL AES-256-GCM no está disponible: las claves nuevas se almacenan sin cifrar y las ya cifradas no se pueden utilizar.'),
            array('Avisos por correo', $this->get_setting('email_alerts_enabled') ? true : 'info', $this->get_setting('email_alerts_enabled') ? 'Alertas críticas activas, con límite de una por tipo/usuario cada seis horas.' : 'Alertas de correo opcionales desactivadas.'),
            array('Mantenimiento diario', (bool) wp_next_scheduled(self::CRON_HOOK), (defined('DISABLE_WP_CRON') && DISABLE_WP_CRON) ? 'WP-Cron desactivado; se necesita un cron de servidor para ejecutar las revisiones.' : 'Comprueba que WP-Cron se ejecuta periódicamente y no sólo con visitas.'),
            array('2FA administradores', !$this->get_setting('two_factor_enabled') || $admins_ok, !$this->get_setting('two_factor_enabled') ? 'No aplica mientras el módulo 2FA esté desactivado.' : ($admins_ok ? 'Todos los administradores tienen 2FA.' : 'Hay administradores sin 2FA.')),
            array('CSP', $this->get_setting('csp_mode') === 'enforce' ? true : 'info', 'Modo: ' . $this->get_setting('csp_mode') . '. Report-Only sólo registra violaciones, no bloquea scripts.'),
            array('HSTS', $this->get_setting('hsts_enabled') ? true : 'info', $this->get_setting('hsts_enabled') ? 'Activado.' : 'Desactivado por seguridad hasta validar HTTPS/subdominios.'),
            array('Application Passwords', $app_passwords_protected ? true : 'info', $app_passwords_detail),
            array('Tablas de seguridad', $schema_ok, $schema_ok ? 'Tablas de integridad y bloqueo de IP disponibles.' : 'La migración de las tablas de seguridad no está completa; revisa permisos/errores de base de datos.'),
            $this->software_update_diagnostic(),
            array('Editor de archivos', defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT ? true : 'info', defined('DISALLOW_FILE_EDIT') && DISALLOW_FILE_EDIT ? 'Desactivado por constante.' : 'Activo por decisión de configuración. Una cuenta admin comprometida podría editar código; valora DISALLOW_FILE_EDIT en wp-config.php.'),
            array('Registro abierto', !get_option('users_can_register') || get_option('default_role') !== 'administrator', get_option('users_can_register') ? 'Registro abierto con rol por defecto: ' . get_option('default_role') . '.' : 'Registro de usuarios cerrado.'),
            array('Usuario «admin»', !username_exists('admin') ? true : 'info', username_exists('admin') ? 'Existe una cuenta llamada admin: es el primer objetivo de fuerza bruta.' : 'No existe la cuenta admin.'),
            array('FORCE_SSL_ADMIN', defined('FORCE_SSL_ADMIN') && FORCE_SSL_ADMIN ? true : 'info', defined('FORCE_SSL_ADMIN') && FORCE_SSL_ADMIN ? 'Activo.' : 'No definido; el admin depende de la URL configurada.'),
            array('Proxies de confianza', $this->get_setting('trusted_proxies') !== '' ? true : 'info', $this->get_setting('trusted_proxies') !== '' ? 'Declarados: se acepta la IP real sólo desde esos proxies.' : 'Ninguno declarado: se usa REMOTE_ADDR y se ignoran cabeceras falsificables.'),
        );
    }

    public function render_admin_page() {
        if (!current_user_can('manage_options')) {
            return;
        }
        $settings = $this->settings();
        $tab = isset($_GET['tab']) ? sanitize_key($_GET['tab']) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
        ?>
        <div class="wrap">
            <h1>WP Security Hardening Pro <small>v<?php echo esc_html(self::VERSION); ?></small></h1>
            <p>Instalar, activar y olvidar. No tienes que configurar nada.</p>
            <nav class="nav-tab-wrapper">
                <?php foreach (array('overview' => 'Protección', 'settings' => 'Avanzado', 'audit' => 'Auditoría', 'waf' => 'Cortafuegos', 'ip-blocks' => 'Bloqueo IP', 'integrity' => 'Integridad', 'uploads' => 'Escáner uploads') as $key => $label) : ?>
                    <a class="nav-tab <?php echo $tab === $key ? 'nav-tab-active' : ''; ?>" href="<?php echo esc_url(admin_url('options-general.php?page=wshp-meridianset&tab=' . $key)); ?>"><?php echo esc_html($label); ?></a>
                <?php endforeach; ?>
            </nav>
            <?php
            settings_errors(self::OPTION);
            if ($tab === 'settings') {
                $this->render_settings_tab($settings);
            } elseif ($tab === 'audit') {
                $this->render_audit_tab();
            } elseif ($tab === 'waf') {
                $this->render_waf_tab();
            } elseif ($tab === 'ip-blocks') {
                $this->render_ip_blocks_tab();
            } elseif ($tab === 'integrity') {
                $this->render_integrity_tab();
            } elseif ($tab === 'uploads') {
                $this->render_uploads_tab();
            } else {
                $this->render_overview_tab();
            }
            ?>
        </div>
        <?php
    }

    private function recommended_preset() {
        // «Instalar y olvidar»: todo lo seguro encendido, lo delicado apagado.
        // No toca elecciones personales previas delicadas al aplicarse a mano:
        // sólo enciende la protección base y apaga el modo prueba/auto-baneo.
        return array(
            'security_headers' => 1, 'block_user_enumeration' => 1,
            'harden_uploads' => 1, 'protect_uploads_php' => 1,
            'protect_sensitive_files' => 1, 'bruteforce_enabled' => 1,
            'audit_enabled' => 1, 'integrity_enabled' => 1,
            'two_factor_enabled' => 1, 'waf_enabled' => 1,
            'waf_log_only' => 0, 'waf_block_sensitive' => 1,
            'waf_block_injection' => 1, 'waf_block_scanners' => 1,
            'waf_block_methods' => 1, 'waf_block_enumeration' => 1,
            'waf_block_bad_login_users' => 1, 'waf_guard_registration' => 1,
            'waf_guard_comments' => 1, 'waf_auto_ban' => 0,
            'auto_ip_block_enabled' => 0, 'preset_190_reviewed' => 1,
        );
    }

    private function save_settings_patch($patch, $audit_event, $audit_text) {
        $settings = $this->settings();
        foreach ($patch as $key => $value) {
            $settings[$key] = $value;
        }
        update_option(self::OPTION, $settings, true);
        $this->settings_cache = $settings;
        $this->ip_allowed_cache = array();
        $this->client_ip_cache = null;
        $this->audit($audit_event, $audit_text);
    }

    public function handle_apply_recommended() {
        $this->require_admin_action('wshp_apply_recommended');
        $this->save_settings_patch($this->recommended_preset(), 'recommended_preset_applied', 'Protección recomendada aplicada desde la pantalla principal');
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'wshp_done' => 'recommended'), admin_url('options-general.php')));
        exit;
    }

    public function handle_simple_auto_ban() {
        $this->require_admin_action('wshp_simple_auto_ban');
        $on = !empty($_POST['waf_auto_ban']) ? 1 : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- nonce verificado en require_admin_action
        $this->save_settings_patch(array('waf_auto_ban' => $on, 'preset_190_reviewed' => 1), 'simple_auto_ban_changed', $on ? 'Bloqueo de IP reincidentes activado' : 'Bloqueo de IP reincidentes desactivado');
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'wshp_done' => 'autoban'), admin_url('options-general.php')));
        exit;
    }

    public function handle_allow_my_ip() {
        $this->require_admin_action('wshp_allow_my_ip');
        $ip = $this->client_ip();
        if (filter_var($ip, FILTER_VALIDATE_IP) && $ip !== '0.0.0.0') {
            $list = $this->clean_ip_allowlist(trim((string) $this->get_setting('ip_allowlist') . "
" . $ip));
            $this->save_settings_patch(array('ip_allowlist' => $list), 'own_ip_allowlisted', 'IP actual añadida a la lista de confianza');
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'wshp_done' => 'allowlist'), admin_url('options-general.php')));
        exit;
    }

    private function plain_reason($reason) {
        $map = array(
            'ruta_sensible' => 'Buscaba archivos privados (contraseñas, copias, configuración)',
            'sqli' => 'Intentaba robar datos de la base de datos',
            'xss' => 'Intentaba inyectar código en la página',
            'traversal_lfi' => 'Intentaba salir de su carpeta y leer archivos del servidor',
            'wrapper_lfi_rfi' => 'Intentaba cargar archivos externos',
            'rce' => 'Intentaba ejecutar comandos en el servidor',
            'escaner_conocido' => 'Herramienta automática de escaneo',
            'metodo_http_anomalo' => 'Petición rara, no es un navegador normal',
            'enumeracion_autor' => 'Intentaba averiguar nombres de usuario',
            'login_usuario_inexistente' => 'Probaba entrar con un usuario que no existe',
            'login_usuario_comun_inexistente' => 'Probaba entrar con usuarios típicos de ataque (admin, test…)',
            'xmlrpc_metodo_abuso' => 'Abuso de la puerta XML-RPC',
            'registro_honeypot' => 'Robot intentando registrarse',
            'registro_spam' => 'Registro sospechoso',
            'registro_email_desechable' => 'Registro con correo desechable',
            'registro_limite_ip' => 'Demasiados registros desde la misma dirección',
            'comentario_spam_enlaces' => 'Comentario con enlaces masivos',
        );
        return isset($map[$reason]) ? $map[$reason] : 'Acceso malicioso';
    }

    private function render_overview_tab() {
        global $wpdb;
        $active = (bool) $this->get_setting('waf_enabled') && !$this->get_setting('waf_log_only');
        $testing = (bool) $this->get_setting('waf_enabled') && (bool) $this->get_setting('waf_log_only');
        if (isset($_GET['wshp_done'])) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
            echo '<div class="notice notice-success inline"><p>Hecho. No tienes que hacer nada más.</p></div>';
        }
        echo '<div style="background:#fff;border:1px solid #dcdcde;border-left:6px solid ' . ($active ? '#008a20' : '#dba617') . ';border-radius:6px;padding:20px 22px;margin:18px 0;max-width:860px">';
        if ($active) {
            echo '<h2 style="margin:0 0 8px;font-size:24px">🛡 Protección activa</h2>';
            echo '<p style="font-size:15px;margin:0">Tu web está protegida y no tienes que configurar nada. Cuando alguien intenta entrar por donde no debe, buscar archivos privados o probar contraseñas, se le cierra la puerta en ese momento. Tus visitantes normales no notan nada.</p>';
        } elseif ($testing) {
            echo '<h2 style="margin:0 0 8px;font-size:24px">Protección en modo prueba</h2>';
            echo '<p style="font-size:15px">Ahora mismo sólo apunta los ataques, no los corta (así quedó de la versión anterior). Pulsa el botón y quedará protegida de verdad, sin bloquear IP enteras ni cerrar la web a nadie bueno.</p>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field('wshp_apply_recommended');
            echo '<input type="hidden" name="action" value="wshp_apply_recommended">';
            submit_button('Aplicar protección recomendada', 'primary button-hero', 'submit', false);
            echo '</form>';
        } else {
            echo '<h2 style="margin:0 0 8px;font-size:24px">Protección desactivada</h2>';
            echo '<p style="font-size:15px">El cortafuegos está apagado. Pulsa el botón para encender la protección recomendada.</p>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field('wshp_apply_recommended');
            echo '<input type="hidden" name="action" value="wshp_apply_recommended">';
            submit_button('Aplicar protección recomendada', 'primary button-hero', 'submit', false);
            echo '</form>';
        }
        echo '</div>';

        $table = $wpdb->prefix . 'wshp_waf_events';
        $since = gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS);
        $last24 = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE created_at >= %s", $since)); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results("SELECT created_at, ip, path, reason, action FROM {$table} ORDER BY id DESC LIMIT 10", ARRAY_A); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        echo '<h2>Lo que ha parado</h2>';
        echo '<p>En las últimas 24 horas: <strong>' . esc_html($last24) . '</strong> accesos maliciosos ' . ($active ? 'cortados' : 'detectados') . '.</p>';
        if ($rows) {
            echo '<table class="widefat striped" style="max-width:860px"><thead><tr><th>Cuándo (UTC)</th><th>Qué intentaba</th><th>Dirección que buscaba</th></tr></thead><tbody>';
            foreach ((array) $rows as $row) {
                echo '<tr><td>' . esc_html($row['created_at']) . '</td><td>' . esc_html($this->plain_reason($row['reason'])) . '</td><td><code>' . esc_html($row['path']) . '</code></td></tr>';
            }
            echo '</tbody></table>';
        } else {
            echo '<p>Todavía no ha tenido que parar a nadie. Cuando lo haga, lo verás aquí en lenguaje claro.</p>';
        }

        echo '<h2 style="margin-top:26px">Las únicas decisiones (opcionales)</h2>';
        echo '<div style="background:#fff;border:1px solid #dcdcde;border-radius:6px;padding:16px 20px;max-width:860px">';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wshp_simple_auto_ban');
        echo '<input type="hidden" name="action" value="wshp_simple_auto_ban">';
        echo '<p><label><input type="checkbox" name="waf_auto_ban" value="1" ' . checked(!empty($this->settings()['waf_auto_ban']), true, false) . '> <strong>Bloquear también la IP de quien reincide</strong></label><br>';
        echo '<span class="description">Sin marcar ya estás protegido: cada ataque se corta uno a uno. Márcalo sólo si quieres que, tras varios intentos, esa dirección quede fuera una hora. Déjalo sin marcar si tu web usa Cloudflare u otro proxy y no estás seguro.</span></p>';
        submit_button('Guardar', 'secondary', 'submit', false);
        echo '</form>';
        echo '<hr>';
        echo '<p><strong>Tu conexión actual:</strong> <code>' . esc_html($this->client_ip()) . '</code>. Si añades tu IP a la lista de confianza, nunca se te cortará a ti.</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wshp_allow_my_ip');
        echo '<input type="hidden" name="action" value="wshp_allow_my_ip">';
        submit_button('Añadir mi IP actual a la lista de confianza', 'secondary', 'submit', false);
        echo '</form>';
        if ($active) {
            echo '<hr><p>¿Has tocado algo en Avanzado y quieres volver a lo recomendado? </p>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field('wshp_apply_recommended');
            echo '<input type="hidden" name="action" value="wshp_apply_recommended">';
            submit_button('Aplicar protección recomendada', 'secondary', 'submit', false);
            echo '</form>';
        }
        echo '</div>';
        echo '<p style="margin-top:16px" class="description">Todo lo demás (cabeceras, login, subidas, auditoría) ya viene puesto como debe. Lo técnico está en la pestaña Avanzado, por si un día lo necesitas; no hace falta entrar.</p>';

        echo '<details style="margin-top:22px;max-width:860px"><summary style="cursor:pointer;font-weight:600">Diagnóstico técnico (sólo si te lo pide un técnico)</summary>';
        echo '<table class="widefat striped" style="margin-top:12px"><thead><tr><th>Control</th><th>Estado</th><th>Detalle</th></tr></thead><tbody>';
        foreach ($this->diagnostics() as $row) {
            $this->status_row($row[0], $row[1], $row[2]);
        }
        echo '</tbody></table></details>';
    }

    private function checkbox_row($settings, $key, $label, $help = '') {
        echo '<tr><th scope="row">' . esc_html($label) . '</th><td><label><input type="checkbox" name="' . esc_attr(self::OPTION) . '[' . esc_attr($key) . ']" value="1" ' . checked(!empty($settings[$key]), true, false) . '> Activado</label>';
        if ($help) {
            echo '<p class="description">' . esc_html($help) . '</p>';
        }
        echo '</td></tr>';
    }

    private function number_row($settings, $key, $label, $min, $max) {
        echo '<tr><th scope="row"><label for="wshp_' . esc_attr($key) . '">' . esc_html($label) . '</label></th><td><input class="small-text" type="number" min="' . esc_attr($min) . '" max="' . esc_attr($max) . '" id="wshp_' . esc_attr($key) . '" name="' . esc_attr(self::OPTION) . '[' . esc_attr($key) . ']" value="' . esc_attr($settings[$key]) . '"></td></tr>';
    }

    private function render_settings_tab($settings) {
        ?>
        <div class="notice notice-warning inline"><p><strong>Avanzado:</strong> no necesitas tocar nada aquí. La protección recomendada ya viene activada; cambia algo sólo si sabes qué hace.</p></div>
        <form method="post" action="options.php">
            <?php settings_fields('wshp_meridianset_group'); ?>
            <h2>Hardening</h2>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'security_headers', 'Cabeceras de seguridad');
                $this->checkbox_row($settings, 'custom_login_enabled', 'Ruta personalizada de acceso', 'Oculta wp-login.php y el acceso anónimo directo a wp-admin. No renombra físicamente wp-admin para usuarios autenticados.');
                ?>
                <tr><th scope="row"><label for="wshp_custom_login_slug">Slug de acceso</label></th><td>
                    <code><?php echo esc_html(trailingslashit(home_url('/'))); ?></code><input type="text" class="regular-text code" id="wshp_custom_login_slug" maxlength="80" name="<?php echo esc_attr(self::OPTION); ?>[custom_login_slug]" value="<?php echo esc_attr($settings['custom_login_slug']); ?>">/
                    <p class="description">Ejemplo: <code><?php echo esc_html($this->custom_login_url()); ?></code>. Guarda esta URL antes de activar la opción. Si estás autenticado, una visita normal (GET) lleva al panel; cualquier envío explícito del formulario de login (POST) se valida siempre.</p>
                </td></tr>
                <?php
                $this->checkbox_row($settings, 'block_xmlrpc', 'Bloquear XML-RPC y pingbacks', 'Desactivado por defecto: bloquearlo rompe Jetpack, la app móvil de WordPress e integraciones XML-RPC. El cortafuegos ya corta los métodos de abuso (multicall/pingback). Actívalo sólo si no usas nada de eso.');
                $this->checkbox_row($settings, 'block_user_enumeration', 'Bloquear enumeración de usuarios', 'Corta ?author=N y REST /wp/v2/users sin sesión. No toca las páginas /author/nombre/.');
                $this->checkbox_row($settings, 'block_author_pages', 'Bloquear también páginas de autor', 'Desactivado por defecto: afecta a SEO/navegación de blogs con archivo de autor.');
                $this->checkbox_row($settings, 'strict_login_identifier', 'Identificador de login estricto', 'Desactivado por defecto: puede romper login por teléfono, DNI, código de cliente o SSO.');
                $this->checkbox_row($settings, 'harden_uploads', 'Endurecer subidas de archivos');
                $this->checkbox_row($settings, 'protect_uploads_php', 'Bloquear ejecución PHP en uploads', 'En Apache intenta instalar una regla .htaccess administrada. En Nginx requiere regla del servidor.');
                $this->checkbox_row($settings, 'protect_sensitive_files', 'Proteger archivos sensibles', 'Bloquea .env, wp-config.php, debug.log, copias .sql/.bak/.old y metadatos .git/.svn/.hg mediante .htaccess en Apache.');
                $this->checkbox_row($settings, 'disable_app_passwords', 'Desactivar Application Passwords', 'Actívalo sólo si ninguna integración WordPress las utiliza. Aunque esté desactivado, las cuentas con 2FA no pueden usar Application Passwords porque no piden código TOTP.');
                $this->checkbox_row($settings, 'block_svg_html_uploads', 'Bloquear subidas SVG/HTML', 'Desactivado por defecto: actívalo sólo si no subes iconos SVG ni archivos HTML legítimos. El SVG con script es un riesgo XSS.');
                ?>
            </table>

            <h2>Cortafuegos de accesos maliciosos</h2>
            <p class="description">Corta antes de que WordPress procese la petición: escaneos de rutas sensibles (.env, .git, wp-config, copias de seguridad, shells), inyecciones obvias en la URL, escáneres conocidos, métodos HTTP anómalos, enumeración de usuarios y login con usuarios inexistentes. Nunca actúa contra usuarios autenticados en wp-admin, tu lista blanca, cron ni WP-CLI, y no inspecciona el contenido de tus formularios. <strong>En instalaciones nuevas corta desde el primer día, sin bloquear IP enteras: cada acceso malo recibe un 403 y la web sigue abierta para todos. El bloqueo de IP reincidentes es opcional.</strong></p>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'waf_enabled', 'Cortafuegos activado');
                $this->checkbox_row($settings, 'waf_log_only', 'Sólo registrar (no cortar)', 'Modo de prueba: registra en la pestaña Cortafuegos lo que cortaría, sin bloquear a nadie ni bloquear IP.');
                $this->checkbox_row($settings, 'waf_block_sensitive', 'Cortar rutas sensibles y shells');
                $this->checkbox_row($settings, 'waf_block_injection', 'Cortar inyecciones en URL/query', 'SQLi/XSS/LFI/traversal inequívocos. Las búsquedas del sitio y el panel quedan fuera del escaneo.');
                $this->checkbox_row($settings, 'waf_block_scanners', 'Cortar escáneres conocidos', 'sqlmap, nikto, nmap, WPScan, gobuster y similares por su firma.');
                $this->checkbox_row($settings, 'waf_block_methods', 'Cortar métodos HTTP anómalos', 'TRACE, CONNECT, DEBUG y WebDAV. GET/POST/HEAD/OPTIONS/PUT/PATCH/DELETE pasan.');
                $this->checkbox_row($settings, 'waf_block_enumeration', 'Cortar enumeración de usuarios', '?author=N en frontend sin sesión. REST /wp/v2/users se corta sin strike de baneo.');
                $this->checkbox_row($settings, 'waf_block_bad_login_users', 'Cortar login con usuarios inexistentes', 'admin/test/root… si esa cuenta no existe. Las cuentas reales siguen con el rate limiting normal.');
                $this->checkbox_row($settings, 'waf_guard_registration', 'Proteger el registro', 'Honeypot invisible y correos desechables (sólo si el registro está abierto). Sin strike de baneo.');
                $this->number_row($settings, 'registration_limit_per_hour', 'Máx. registros por IP y hora (0 = sin límite)', 0, 200);
                $this->checkbox_row($settings, 'waf_guard_comments', 'Comentarios con enlaces masivos a spam', 'Más de 3 enlaces sin sesión: va a spam y suma al contador de la IP.');
                $this->checkbox_row($settings, 'waf_auto_ban', 'Bloquear IP reincidentes automáticamente', 'Opcional y desactivado por defecto. El corte por petición ya protege sin riesgo de cerrar la web a todos si hay un CDN/proxy.');
                $this->number_row($settings, 'waf_threshold', 'Intentos maliciosos antes de bloquear la IP', 2, 50);
                $this->number_row($settings, 'waf_window', 'Ventana del contador (segundos)', 60, 86400);
                $this->number_row($settings, 'waf_lockout', 'Duración del bloqueo de IP (segundos)', 300, 604800);
                $this->number_row($settings, 'waf_log_retention_days', 'Retención del registro de cortes (días)', 1, 365);
                ?>
            </table>

            <h2>Fuerza bruta</h2>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'bruteforce_enabled', 'Rate limiting de login');
                $this->number_row($settings, 'bf_pair_attempts', 'Intentos IP + usuario', 3, 20);
                $this->number_row($settings, 'bf_user_attempts', 'Umbral de alerta por cuenta (no bloquea)', 5, 50);
                $this->number_row($settings, 'bf_ip_attempts', 'Intentos por IP', 10, 200);
                $this->number_row($settings, 'bf_window', 'Ventana (segundos)', 60, 86400);
                $this->number_row($settings, 'bf_lockout', 'Bloqueo (segundos)', 60, 604800);
                ?>
            </table>

            <h2>Bloqueo automático de IP por accesos sospechosos</h2>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'auto_ip_block_enabled', 'Bloquear IP reincidentes', 'Desactivado por defecto hasta confirmar REMOTE_ADDR. Bloquea tras accesos reiterados a rutas ocultas (requiere ruta de login personalizada) o al alcanzar el umbral IP de fallos de contraseña. No actúa por un solo intento.');
                $this->number_row($settings, 'probe_threshold', 'Intentos sospechosos antes de bloquear', 2, 15);
                $this->number_row($settings, 'probe_window', 'Ventana de detección (segundos)', 60, 86400);
                $this->number_row($settings, 'probe_lockout', 'Duración del bloqueo (segundos)', 300, 604800);
                ?>
                <tr><th scope="row"><label for="wshp_ip_allowlist">IP excluidas de bloqueos</label></th><td>
                    <textarea id="wshp_ip_allowlist" class="large-text code" rows="3" name="<?php echo esc_attr(self::OPTION); ?>[ip_allowlist]"><?php echo esc_textarea($settings['ip_allowlist']); ?></textarea>
                    <p class="description">Una IP IPv4/IPv6 o rango CIDR (p. ej. 203.0.113.0/24) por línea, máximo 40. Añade únicamente direcciones de confianza.</p>
                </td></tr>
                <tr><th scope="row"><label for="wshp_trusted_proxies">Proxies de confianza</label></th><td>
                    <textarea id="wshp_trusted_proxies" class="large-text code" rows="3" name="<?php echo esc_attr(self::OPTION); ?>[trusted_proxies]"><?php echo esc_textarea($settings['trusted_proxies']); ?></textarea>
                    <p class="description"><strong>Vacío por defecto y así debe seguir salvo que sepas lo que haces.</strong> Sólo si tu hosting/CDN entra siempre por proxies conocidos, declara aquí sus IP/CIDR: entonces se aceptará CF-Connecting-IP / X-Forwarded-For únicamente cuando la conexión venga de esos proxies. Declarar un rango amplio permitiría falsificar la IP y saltarse bloqueos.</p>
                </td></tr>
            </table>

            <h2>2FA</h2>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'two_factor_enabled', 'Módulo 2FA', 'Si se desactiva, no se solicita 2FA en el login y no aparecen controles de configuración 2FA en los perfiles. Las claves existentes se conservan por si vuelves a activarlo.');
                $this->checkbox_row($settings, 'enforce_admin_2fa', 'Forzar 2FA para administradores', 'Sólo se puede activar cuando todos los administradores tienen 2FA. Mientras esté activo no podrán desactivarlo y las Application Passwords quedarán deshabilitadas para administradores.');
                $this->number_row($settings, 'totp_max_attempts', 'Fallos 2FA antes de bloquear', 3, 10);
                $this->number_row($settings, 'totp_lockout', 'Bloqueo tras fallos 2FA (segundos)', 300, 86400);
                $this->number_row($settings, 'admin_session_hours', 'Sesión admin máxima (horas, 0 = WordPress)', 0, 168);
                ?>
            </table>

            <h2>CSP / HSTS</h2>
            <table class="form-table" role="presentation">
                <tr><th scope="row">Content-Security-Policy</th><td>
                    <select name="<?php echo esc_attr(self::OPTION); ?>[csp_mode]">
                        <option value="off" <?php selected($settings['csp_mode'], 'off'); ?>>Desactivada</option>
                        <option value="report-only" <?php selected($settings['csp_mode'], 'report-only'); ?>>Report-Only (recomendado inicialmente)</option>
                        <option value="enforce" <?php selected($settings['csp_mode'], 'enforce'); ?>>Aplicar</option>
                    </select>
                    <p><textarea name="<?php echo esc_attr(self::OPTION); ?>[csp_policy]" rows="6" class="large-text code"><?php echo esc_textarea($settings['csp_policy']); ?></textarea></p>
                    <p class="description">No actives Enforce hasta comprobar consola, formularios, Elementor, vídeos, fuentes e integraciones.</p>
                </td></tr>
                <tr><th scope="row"><label for="wshp_permissions_policy">Permissions-Policy</label></th><td>
                    <input type="text" id="wshp_permissions_policy" class="large-text code" name="<?php echo esc_attr(self::OPTION); ?>[permissions_policy]" value="<?php echo esc_attr($settings['permissions_policy']); ?>">
                    <p class="description">Por defecto permite cámara/micrófono/geolocalización sólo al propio sitio y NO declara payment, para no bloquear Apple Pay/Google Pay en iframes de Stripe/PayPal. Vacío = no enviar la cabecera.</p>
                </td></tr>
                <?php
                $this->checkbox_row($settings, 'hsts_enabled', 'HSTS', 'Activar sólo cuando HTTPS sea permanente.');
                $this->number_row($settings, 'hsts_max_age', 'HSTS max-age', 300, 63072000);
                $this->checkbox_row($settings, 'hsts_include_subdomains', 'HSTS includeSubDomains', 'No activar hasta validar todos los subdominios.');
                ?>
            </table>

            <h2>Alertas de seguridad</h2>
            <table class="form-table" role="presentation">
                <?php $this->checkbox_row($settings, 'email_alerts_enabled', 'Alertas críticas por email', 'Sólo para cambios de integridad, archivos peligrosos, ataques relevantes y anomalías 2FA. Las alertas se limitan para evitar spam.'); ?>
                <tr><th scope="row"><label for="wshp_security_alert_email">Email de alertas</label></th><td>
                    <input type="email" id="wshp_security_alert_email" class="regular-text" name="<?php echo esc_attr(self::OPTION); ?>[security_alert_email]" value="<?php echo esc_attr($settings['security_alert_email']); ?>" placeholder="<?php echo esc_attr(get_option('admin_email')); ?>">
                    <p class="description">Si lo dejas vacío, utiliza el correo de administración de WordPress. Para garantizar la entrega configura SMTP en el servidor.</p>
                </td></tr>
            </table>

            <h2>Auditoría e integridad</h2>
            <table class="form-table" role="presentation">
                <?php
                $this->checkbox_row($settings, 'audit_enabled', 'Registro de auditoría');
                $this->number_row($settings, 'audit_retention_days', 'Retención de auditoría (días)', 7, 365);
                $this->checkbox_row($settings, 'integrity_enabled', 'Escaneo diario de integridad');
                ?>
            </table>
            <?php submit_button('Guardar configuración'); ?>
        </form>
        <?php
    }

    private function render_audit_tab() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_audit';
        $rows = $wpdb->get_results("SELECT * FROM {$table} ORDER BY id DESC LIMIT 200", ARRAY_A); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        echo '<h2>Últimos 200 eventos</h2>';
        echo '<table class="widefat striped"><thead><tr><th>UTC</th><th>Evento</th><th>Usuario</th><th>IP</th><th>Detalle</th></tr></thead><tbody>';
        foreach ((array) $rows as $row) {
            echo '<tr><td>' . esc_html($row['created_at']) . '</td><td><code>' . esc_html($row['event']) . '</code></td><td>' . esc_html($row['user_id']) . '</td><td>' . esc_html($row['ip']) . '</td><td>' . esc_html($row['details']) . '</td></tr>';
        }
        if (!$rows) {
            echo '<tr><td colspan="5">Sin eventos.</td></tr>';
        }
        echo '</tbody></table>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:16px">';
        wp_nonce_field('wshp_clear_audit');
        echo '<input type="hidden" name="action" value="wshp_clear_audit">';
        submit_button('Vaciar auditoría', 'delete', 'submit', false, array('onclick' => "return confirm('¿Vaciar toda la auditoría?');"));
        echo '</form>';
    }

    private function render_ip_blocks_tab() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_ip_blocks';
        $now = gmdate('Y-m-d H:i:s');
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT ip, source, reason, created_at, expires_at FROM {$table} WHERE expires_at IS NULL OR expires_at > %s ORDER BY created_at DESC LIMIT 250",
            $now
        ), ARRAY_A);
        $own_ip = $this->client_ip();
        echo '<h2>Bloqueos activos de IP</h2>';
        echo '<p>IP vista desde WordPress en tu conexión actual: <code>' . esc_html($own_ip) . '</code>. Si tu sitio usa CDN/proxy, confirma que corresponde al visitante real y no al proxy compartido.</p>';
        echo '<p>Los bloqueos automáticos se activan tras accesos reiterados a rutas ocultas o al alcanzar el umbral de contraseñas fallidas (si la protección antibrutefuerza está activa). No se bloquea por un único intento. Los bloqueos se aplican dentro de WordPress; no sustituyen un firewall del servidor.</p>';
        echo '<table class="widefat striped"><thead><tr><th>IP</th><th>Origen</th><th>Motivo</th><th>Creación (UTC)</th><th>Vence (UTC)</th><th>Acción</th></tr></thead><tbody>';
        foreach ((array) $rows as $row) {
            echo '<tr><td><code>' . esc_html($row['ip']) . '</code></td><td>' . esc_html($row['source']) . '</td><td>' . esc_html($row['reason']) . '</td><td>' . esc_html($row['created_at']) . '</td><td>' . esc_html($row['expires_at'] === null ? 'Permanente' : $row['expires_at']) . '</td><td>';
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
            wp_nonce_field('wshp_ip_unblock');
            echo '<input type="hidden" name="action" value="wshp_ip_unblock"><input type="hidden" name="ip" value="' . esc_attr($row['ip']) . '">';
            submit_button('Desbloquear', 'secondary', 'submit', false);
            echo '</form></td></tr>';
        }
        if (!$rows) {
            echo '<tr><td colspan="6">Sin bloqueos de IP activos.</td></tr>';
        }
        echo '</tbody></table>';
        echo '<h3>Bloquear manualmente</h3>';
        echo '<p>Úsalo sólo para IP verificadas; una IP compartida puede pertenecer a usuarios legítimos. Para proteger a largo plazo, utiliza el WAF del hosting.</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wshp_ip_block');
        echo '<input type="hidden" name="action" value="wshp_ip_block">';
        echo '<label for="wshp_manual_ip">IP: </label> <input id="wshp_manual_ip" class="regular-text code" required name="ip" placeholder="203.0.113.25"> ';
        echo '<label for="wshp_manual_duration">Duración: </label> <select id="wshp_manual_duration" name="duration"><option value="3600">1 hora</option><option value="86400">24 horas</option><option value="604800">7 días</option><option value="0">Permanente</option></select> ';
        submit_button('Bloquear IP', 'secondary', 'submit', false);
        echo '</form>';
        echo '<p><strong>Recuperación:</strong> si te bloqueas accidentalmente, puedes desactivar temporalmente el plugin renombrando su carpeta desde cPanel y solicitar ayuda para liberar la IP. Al desactivar el plugin se retiran también sus bloques .htaccess administrados.</p>';
    }

    public function handle_ip_block() {
        $this->require_admin_action('wshp_ip_block');
        $ip = isset($_POST['ip']) && is_scalar($_POST['ip']) ? trim(wp_unslash((string) $_POST['ip'])) : '';
        $duration = isset($_POST['duration']) ? (int) $_POST['duration'] : 3600;
        if (!in_array($duration, array(0, 3600, 86400, 604800), true) || !$this->is_public_client_ip($ip)) {
            wp_die('IP o duración no válida.', 'Bloquear IP', array('response' => 400, 'back_link' => true));
        }
        if ($this->normalize_ip($ip) === $this->normalize_ip($this->client_ip()) || $this->ip_is_allowed($ip)) {
            wp_die('No se permite bloquear tu propia IP actual ni una dirección excluida.', 'Bloquear IP', array('response' => 400, 'back_link' => true));
        }
        if (!$this->ban_ip($ip, 'Bloqueo manual de administración', $duration, 'manual') && !$this->get_active_ip_ban($this->normalize_ip($ip))) {
            wp_die('No se pudo crear el bloqueo. Comprueba que exista la tabla de bloqueos IP y que MySQL permita escritura.', 'Bloquear IP', array('response' => 500, 'back_link' => true));
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'ip-blocks'), admin_url('options-general.php')));
        exit;
    }

    public function handle_ip_unblock() {
        $this->require_admin_action('wshp_ip_unblock');
        $ip = isset($_POST['ip']) && is_scalar($_POST['ip']) ? trim(wp_unslash((string) $_POST['ip'])) : '';
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            wp_die('IP no válida.', 'Desbloquear IP', array('response' => 400, 'back_link' => true));
        }
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_ip_blocks';
        $deleted = $wpdb->delete($table, array('ip' => $this->normalize_ip($ip)), array('%s'));
        if ($deleted) {
            $this->audit('ip_unblocked', 'Administrador eliminó un bloqueo de IP', 0, array('unblocked_ip' => $this->normalize_ip($ip)));
        }
        $return_tab = isset($_POST['return_tab']) && sanitize_key($_POST['return_tab']) === 'waf' ? 'waf' : 'ip-blocks'; // phpcs:ignore WordPress.Security.NonceVerification.Missing
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => $return_tab), admin_url('options-general.php')));
        exit;
    }

    public function handle_clear_waf() {
        $this->require_admin_action('wshp_clear_waf');
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_waf_events';
        $wpdb->query("TRUNCATE TABLE {$table}"); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'waf'), admin_url('options-general.php')));
        exit;
    }

    private function render_waf_tab() {
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_waf_events';
        $blocks = $wpdb->prefix . 'wshp_ip_blocks';
        $since = gmdate('Y-m-d H:i:s', time() - DAY_IN_SECONDS);
        $last24 = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE created_at >= %s", $since)); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        $rows = $wpdb->get_results($wpdb->prepare(
            "SELECT e.*, b.ip AS banned_ip FROM {$table} e LEFT JOIN {$blocks} b ON b.ip = e.ip AND (b.expires_at IS NULL OR b.expires_at > %s) ORDER BY e.id DESC LIMIT 100",
            gmdate('Y-m-d H:i:s')
        ), ARRAY_A); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
        echo '<h2>Accesos maliciosos cortados</h2>';
        echo '<p>Estado: <strong>' . ($this->get_setting('waf_enabled')
            ? ($this->get_setting('waf_log_only') ? 'SÓLO REGISTRAR (no corta nada)' : 'CORTANDO')
            : 'DESACTIVADO') . '</strong> · Eventos últimas 24 h: <strong>' . esc_html($last24) . '</strong>'
            . ' · Bloqueo de IP tras <strong>' . esc_html(absint($this->get_setting('waf_threshold'))) . '</strong> intentos en '
            . esc_html(absint($this->get_setting('waf_window'))) . ' s, durante '
            . esc_html(absint($this->get_setting('waf_lockout'))) . ' s.</p>';
        echo '<p class="description">Horas en UTC. «cortado» = petición rechazada con 403; «ip_bloqueada» = además la IP quedó bloqueada temporalmente; «registrado» = modo sólo registrar; «spam» = comentario enviado a spam. El registro se limita a una fila por IP y motivo cada 5 minutos para no inundar la base de datos bajo ataque.</p>';
        echo '<table class="widefat striped"><thead><tr><th>Hora (UTC)</th><th>IP</th><th>Método</th><th>Ruta</th><th>Motivo</th><th>Acción</th><th>Desbloquear IP</th></tr></thead><tbody>';
        foreach ((array) $rows as $row) {
            $ban = !empty($row['banned_ip']);
            echo '<tr><td>' . esc_html($row['created_at']) . '</td><td><code>' . esc_html($row['ip']) . '</code></td><td>'
                . esc_html($row['method']) . '</td><td><code>' . esc_html($row['path']) . '</code></td><td><code>'
                . esc_html($row['reason']) . '</code></td><td>' . esc_html($row['action']) . '</td><td>';
            if ($ban) {
                echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
                wp_nonce_field('wshp_ip_unblock');
                echo '<input type="hidden" name="action" value="wshp_ip_unblock">'
                    . '<input type="hidden" name="return_tab" value="waf">'
                    . '<input type="hidden" name="ip" value="' . esc_attr($row['ip']) . '">';
                submit_button('Desbloquear', 'secondary', 'submit', false);
                echo '</form>';
            } else {
                echo '—';
            }
            echo '</td></tr>';
        }
        if (!$rows) {
            echo '<tr><td colspan="7">Todavía no se ha cortado ningún acceso.</td></tr>';
        }
        echo '</tbody></table>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="margin-top:16px">';
        wp_nonce_field('wshp_clear_waf');
        echo '<input type="hidden" name="action" value="wshp_clear_waf">';
        submit_button('Vaciar registro de cortes', 'delete', 'submit', false, array('onclick' => "return confirm('¿Vaciar el registro de cortes?');"));
        echo '</form>';
    }

    private function render_integrity_tab() {
        $ready = (bool) get_option(self::BASELINE_OPTION);
        $findings = get_option(self::FINDINGS_OPTION, array());
        $last = absint(get_option(self::LAST_SCAN_OPTION, 0));
        echo '<h2>Integridad de archivos</h2>';
        echo '<p>Línea base: <strong>' . ($ready ? 'CREADA' : 'NO CREADA') . '</strong>. La línea base debe crearse cuando el sitio esté en un estado conocido y limpio. Tras una actualización legítima de WordPress/plugins/tema, revisa los cambios y vuelve a crearla.</p>';
        if ($last) {
            echo '<p>Último escaneo: ' . esc_html(wp_date('Y-m-d H:i:s', $last)) . '</p>';
        }
        echo '<div style="display:flex;gap:10px;flex-wrap:wrap">';
        $this->integrity_form('wshp_integrity_baseline', $ready ? 'Recrear línea base' : 'Crear línea base', $ready ? "¿Recrear la línea base? Hazlo sólo si los cambios actuales son legítimos." : '¿Crear línea base ahora?');
        if ($ready) {
            $this->integrity_form('wshp_integrity_scan', 'Escanear ahora', '¿Ejecutar escaneo de integridad?');
        }
        echo '</div>';
        if (is_array($findings) && isset($findings['counts'])) {
            echo '<h3>Último resultado</h3><p>Cambiados: <strong>' . esc_html($findings['counts']['changed']) . '</strong> · Nuevos: <strong>' . esc_html($findings['counts']['new']) . '</strong> · Eliminados: <strong>' . esc_html($findings['counts']['deleted']) . '</strong> · Escaneados: <strong>' . esc_html($findings['scanned']) . '</strong></p>';
            if (!empty($findings['truncated'])) {
                echo '<div class="notice notice-error inline"><p><strong>Escaneo incompleto:</strong> límite de archivos o errores de lectura/recorrido (fallos: ' . esc_html(isset($findings['read_errors']) ? absint($findings['read_errors']) : 0) . '). El resultado no debe considerarse limpio.</p></div>';
            }
            foreach (array('changed' => 'Modificados', 'new' => 'Nuevos', 'deleted' => 'Eliminados') as $key => $label) {
                if (!empty($findings[$key])) {
                    echo '<h4>' . esc_html($label) . '</h4><pre style="max-height:280px;overflow:auto;background:#fff;padding:12px;border:1px solid #ccd0d4">' . esc_html(implode("\n", $findings[$key])) . '</pre>';
                }
            }
            if (!empty($findings['uploads_rules_version']) && version_compare((string) $findings['uploads_rules_version'], self::VERSION, '<')) {
                echo '<p><em>El informe de uploads asociado a esta revisión se generó con reglas anteriores. Ejecuta un nuevo escaneo independiente.</em></p>';
            }
            if (!empty($findings['dangerous_uploads'])) {
                $danger_count = isset($findings['dangerous_uploads_count']) ? absint($findings['dangerous_uploads_count']) : count($findings['dangerous_uploads']);
                echo '<h4 style="color:#b32d2e">Archivos de uploads que requieren revisión (' . esc_html($danger_count) . ')</h4><pre style="max-height:280px;overflow:auto;background:#fff;padding:12px;border:1px solid #b32d2e">' . esc_html(implode("\n", $findings['dangerous_uploads'])) . '</pre>';
            }
            if (!empty($findings['uploads_truncated']) || !empty($findings['uploads_error'])) {
                echo '<div class="notice notice-warning inline"><p><strong>Revisión de uploads incompleta:</strong> ' . esc_html(!empty($findings['uploads_error']) ? $findings['uploads_error'] : 'se alcanzó el límite de archivos examinados.') . '</p></div>';
            }
        }
        echo '<h3>Escáner independiente de uploads</h3>';
        echo '<p>Este análisis funciona <strong>sin línea base</strong> y muestra los nombres, rutas, fechas y riesgos. <a href="' . esc_url(admin_url('options-general.php?page=wshp-meridianset&tab=uploads')) . '">Ver escáner de uploads</a>.</p>';
        echo '<h3>Protección del directorio uploads</h3>';
        list($ok, $detail) = $this->upload_protection_status();
        echo '<p><strong>' . ($ok ? 'OK' : 'REVISAR') . ':</strong> ' . esc_html($detail) . '</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field('wshp_apply_upload_protection');
        echo '<input type="hidden" name="action" value="wshp_apply_upload_protection">';
        submit_button('Aplicar/reparar protección uploads', 'secondary');
        echo '</form>';
    }

    private function render_uploads_tab() {
        $report = get_option(self::UPLOADS_REPORT_OPTION, array());
        echo '<h2>Análisis de seguridad de uploads</h2>';
        echo '<p>El análisis funciona <strong>sin crear línea base</strong>. Clasifica los hallazgos en <strong>PROTEGIDO</strong> (contenido restrictivo reconocido), <strong>REVISAR</strong> (procedencia o reglas no verificadas) y <strong>PELIGROSO</strong> (patrones de alto riesgo). <strong>No es un antivirus</strong>: no ejecuta archivos, no detecta todas las amenazas y no elimina nada. PELIGROSO no demuestra por sí solo que exista malware.</p>';
        echo '<p>Una coincidencia indica que un archivo merece revisión; no demuestra intrusión. La fecha de modificación <strong>no es la fecha de subida</strong>, y la IP de un aviso automático puede pertenecer a quien activó WP-Cron.</p>';
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline-block;margin:8px 14px 14px 0">';
        wp_nonce_field('wshp_uploads_scan');
        echo '<input type="hidden" name="action" value="wshp_uploads_scan">';
        submit_button('Escanear uploads ahora', 'primary', 'submit', false);
        echo '</form>';
        if (!empty($report['time']) && is_array($report)) {
            echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '" style="display:inline-block;margin:8px 0 14px">';
            wp_nonce_field('wshp_uploads_export');
            echo '<input type="hidden" name="action" value="wshp_uploads_export">';
            submit_button('Exportar informe CSV', 'secondary', 'submit', false);
            echo '</form>';
        }
        if (empty($report['time'])) {
            echo '<div class="notice notice-info inline"><p><strong>Todavía no hay informe guardado.</strong> Pulsa «Escanear uploads ahora» para obtener los archivos y sus rutas, sin crear la línea base.</p></div>';
            return;
        }
        if (empty($report['rules_version']) || version_compare((string) $report['rules_version'], self::VERSION, '<')) {
            echo '<div class="notice notice-warning inline"><p><strong>Informe antiguo:</strong> la clasificación fue calculada con reglas anteriores. Pulsa «Escanear uploads ahora» para aplicar los criterios de la versión actual.</p></div>';
        }
        $count = absint(isset($report['dangerous_count']) ? $report['dangerous_count'] : 0);
        $scanned = absint(isset($report['scanned']) ? $report['scanned'] : 0);
        $risks = isset($report['risk_counts']) && is_array($report['risk_counts']) ? $report['risk_counts'] : array();
        $high = absint(isset($risks['alto']) ? $risks['alto'] : 0);
        $medium = absint(isset($risks['medio']) ? $risks['medio'] : 0);
        $low = absint(isset($risks['bajo']) ? $risks['bajo'] : 0);
        $incomplete = !empty($report['truncated']) || !empty($report['error']);
        echo '<p><strong>Último análisis:</strong> ' . esc_html(wp_date('Y-m-d H:i:s', absint($report['time']))) . ' · <strong>Archivos revisados:</strong> ' . esc_html($scanned) . ' · <strong>Hallazgos (incluye protectores reconocidos):</strong> ' . esc_html($count) . ' (alto: ' . esc_html($high) . '; medio: ' . esc_html($medium) . '; bajo: ' . esc_html($low) . ')</p>';
        if (!empty($report['basedir'])) {
            echo '<p><strong>Carpeta uploads:</strong> <code>' . esc_html($report['basedir']) . '</code></p>';
        }
        if ($incomplete) {
            echo '<div class="notice notice-error inline"><p><strong>REVISIÓN INCOMPLETA:</strong> no se puede concluir que el resto de archivos sean seguros. ' . esc_html(!empty($report['error']) ? $report['error'] : 'Se alcanzó el límite de tiempo o archivos (50.000 / 12 segundos).') . '</p></div>';
        } elseif ($count === 0) {
            echo '<div class="notice notice-success inline"><p>No se detectaron coincidencias con estas reglas heurísticas. Esto no equivale a certificar que el sitio esté limpio.</p></div>';
        }
        if ($count > 0) {
            echo '<p><strong>Importante:</strong> no elimines nada automáticamente. Haz una copia de seguridad y revisa primero PELIGROSO y REVISAR. Los protectores reconocidos no requieren eliminación. No abras URLs públicas de archivos sospechosos.</p>';
            if ($count > 200) {
                echo '<div class="notice notice-warning inline"><p>Hay ' . esc_html($count) . ' coincidencias. Se muestran como máximo 200; la revisión no equivale a una lista completa.</p></div>';
            }
            echo '<div style="overflow-x:auto"><table class="widefat striped"><thead><tr><th>Estado</th><th>Riesgo</th><th>Ruta completa del archivo</th><th>Tipo</th><th>Motivo</th><th>Tamaño</th><th>Modificado</th><th>SHA-256 (si procede)</th></tr></thead><tbody>';
            foreach ((array) (isset($report['items']) ? $report['items'] : array()) as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $risk = isset($item['risk']) ? $item['risk'] : 'medio';
                $risk_color = $risk === 'alto' ? '#b32d2e' : ($risk === 'medio' ? '#996500' : '#2271b1');
                $modified = isset($item['mtime']) && is_numeric($item['mtime']) && (int) $item['mtime'] > 0 ? wp_date('Y-m-d H:i:s', (int) $item['mtime']) : 'No disponible';
                $size = isset($item['size']) && is_numeric($item['size']) ? size_format((int) $item['size']) : 'No disponible';
                $status = !empty($item['status']) ? $item['status'] : ($risk === 'alto' ? 'peligroso' : ($risk === 'medio' ? 'revisar' : 'protegido'));
                echo '<tr><td><strong style="color:' . esc_attr($risk_color) . '">' . esc_html(strtoupper($status)) . '</strong></td><td>' . esc_html(strtoupper($risk)) . '</td>';
                $full_path = rtrim(isset($report['basedir']) ? $report['basedir'] : '', '/') . '/' . ltrim(isset($item['path']) ? $item['path'] : '', '/');
                echo '<td><code style="overflow-wrap:anywhere">' . esc_html($full_path) . '</code></td>';
                echo '<td>' . esc_html(isset($item['kind']) ? $item['kind'] : '') . '</td>';
                echo '<td>' . esc_html(isset($item['reason']) ? $item['reason'] : '') . '</td>';
                echo '<td>' . esc_html($size) . '</td><td>' . esc_html($modified) . '</td>';
                echo '<td><code style="overflow-wrap:anywhere">' . esc_html(!empty($item['sha256']) ? $item['sha256'] : 'No calculado') . '</code></td></tr>';
            }
            echo '</tbody></table></div>';
        }
    }

    public function handle_uploads_scan() {
        $this->require_admin_action('wshp_uploads_scan');
        $result = $this->run_uploads_security_scan('manual');
        if (is_wp_error($result)) {
            wp_die(esc_html($result->get_error_message()), 'Escaneo de uploads', array('response' => 429, 'back_link' => true));
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'uploads'), admin_url('options-general.php')));
        exit;
    }

    private function safe_csv_field($value) {
        $value = str_replace(array("\r", "\n", "\0"), ' ', (string) $value);
        // Proteger Excel/LibreOffice frente a fórmulas maliciosas en nombres de archivo.
        if (preg_match('/^\s*[=+\-@\t]/u', $value)) {
            $value = "'" . $value;
        }
        return $value;
    }

    public function handle_uploads_export() {
        $this->require_admin_action('wshp_uploads_export');
        $report = get_option(self::UPLOADS_REPORT_OPTION, array());
        if (!is_array($report) || empty($report['time'])) {
            wp_die('No hay informe de uploads para exportar.', 'Escáner uploads', array('response' => 404));
        }
        if (headers_sent()) {
            wp_die('No se puede iniciar la descarga porque ya se enviaron cabeceras.', 'Exportar CSV');
        }
        nocache_headers();
        header('Content-Type: text/csv; charset=UTF-8');
        header('Content-Disposition: attachment; filename="wshp-uploads-' . gmdate('Ymd-His', absint($report['time'])) . '.csv"');
        header('X-Content-Type-Options: nosniff');
        $output = fopen('php://output', 'w');
        if (!$output) {
            exit;
        }
        fprintf($output, "\xEF\xBB\xBF"); // UTF-8 BOM para Excel.
        fputcsv($output, array('estado', 'riesgo', 'ruta_completa', 'ruta_relativa_uploads', 'tipo', 'motivo', 'bytes', 'modificado_local', 'sha256'), ',', '"', '\\');
        foreach ((array) (isset($report['items']) ? $report['items'] : array()) as $item) {
            if (!is_array($item)) {
                continue;
            }
            $mtime = isset($item['mtime']) && is_numeric($item['mtime']) && (int) $item['mtime'] > 0 ? wp_date('Y-m-d H:i:s', (int) $item['mtime']) : '';
            $row = array(
                isset($item['status']) ? $item['status'] : 'informe_antiguo',
                isset($item['risk']) ? $item['risk'] : '',
                rtrim(isset($report['basedir']) ? $report['basedir'] : '', '/') . '/' . ltrim(isset($item['path']) ? $item['path'] : '', '/'),
                isset($item['path']) ? $item['path'] : '',
                isset($item['kind']) ? $item['kind'] : '',
                isset($item['reason']) ? $item['reason'] : '',
                isset($item['size']) && is_numeric($item['size']) ? (string) $item['size'] : '',
                $mtime,
                isset($item['sha256']) ? $item['sha256'] : '',
            );
            fputcsv($output, array_map(array($this, 'safe_csv_field'), $row), ',', '"', '\\');
        }
        fclose($output);
        exit;
    }

    private function integrity_form($action, $label, $confirm) {
        echo '<form method="post" action="' . esc_url(admin_url('admin-post.php')) . '">';
        wp_nonce_field($action);
        echo '<input type="hidden" name="action" value="' . esc_attr($action) . '">';
        submit_button($label, 'secondary', 'submit', false, array('onclick' => 'return confirm(' . wp_json_encode($confirm) . ');'));
        echo '</form>';
    }

    public function handle_integrity_baseline() {
        $this->require_admin_action('wshp_integrity_baseline');
        $count = $this->build_integrity_baseline();
        if (is_wp_error($count)) {
            wp_die(esc_html($count->get_error_message()), 'Error de integridad', array('response' => 500, 'back_link' => true));
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'integrity', 'wshp_files' => $count), admin_url('options-general.php')));
        exit;
    }

    public function handle_integrity_scan() {
        $this->require_admin_action('wshp_integrity_scan');
        $this->run_integrity_scan();
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'integrity'), admin_url('options-general.php')));
        exit;
    }

    public function handle_upload_protection() {
        $this->require_admin_action('wshp_apply_upload_protection');
        $result = $this->apply_upload_php_protection();
        if (is_wp_error($result)) {
            wp_die(esc_html($result->get_error_message()), 'Error de protección de uploads', array('response' => 500, 'back_link' => true));
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'integrity'), admin_url('options-general.php')));
        exit;
    }

    public function handle_test_alert() {
        $this->require_admin_action('wshp_test_alert');
        $email = $this->get_setting('security_alert_email');
        if (!is_email($email)) {
            $email = get_option('admin_email');
        }
        if (!is_email($email)) {
            $this->set_2fa_admin_notice('error', 'No hay ninguna dirección de correo válida para probar las alertas.');
        } else {
            $sent = wp_mail($email, '[Seguridad WordPress] Correo de prueba',
                'Prueba de correo del plugin Security Hardening en ' . home_url('/') . '.' . "\n"
                . 'Fecha UTC: ' . gmdate('Y-m-d H:i:s') . "\n"
                . 'Si has recibido este correo, el envío funciona para esta prueba.');
            $this->set_2fa_admin_notice($sent ? 'success' : 'error', $sent
                ? 'El servidor de correo aceptó el mensaje de prueba. Confirma también su recepción en la bandeja de entrada.'
                : 'WordPress no pudo enviar el correo de prueba. Revisa SMTP o los registros del servidor.');
        }
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'overview'), admin_url('options-general.php')));
        exit;
    }

    public function handle_clear_audit() {
        $this->require_admin_action('wshp_clear_audit');
        global $wpdb;
        $table = $wpdb->prefix . 'wshp_audit';
        $wpdb->query("TRUNCATE TABLE {$table}"); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
        wp_safe_redirect(add_query_arg(array('page' => 'wshp-meridianset', 'tab' => 'audit'), admin_url('options-general.php')));
        exit;
    }

    private function require_admin_action($nonce_action) {
        if (!current_user_can('manage_options')) {
            wp_die('No autorizado.');
        }
        check_admin_referer($nonce_action);
    }
}

register_activation_hook(__FILE__, array('WSHP_Meridianset_134', 'activate'));
register_deactivation_hook(__FILE__, array('WSHP_Meridianset_134', 'deactivate'));
WSHP_Meridianset_134::instance();

} // Fin de la guarda class_exists: si otra copia ya cargó la clase, esta queda inactiva sin fatal.
