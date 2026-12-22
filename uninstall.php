<?php
/**
 * Desinstalación de WP Security Hardening Pro.
 *
 * Se ejecuta sólo cuando el administrador borra el plugin desde WordPress.
 * Elimina ajustes, tablas, cron, reglas .htaccess administradas y metadatos 2FA.
 * OJO: al borrar los secretos 2FA, las cuentas dejan de pedir código TOTP.
 * Soporta Multisite recorriendo los sitios de la red.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

function wshp_uninstall_site() {
    global $wpdb;

    wp_clear_scheduled_hook('wshp_daily_security_maintenance');

    foreach (array(
        'wshp_meridianset_settings',
        'wshp_meridianset_db_version',
        'wshp_integrity_baseline_ready',
        'wshp_integrity_last_findings',
        'wshp_integrity_last_scan',
        'wshp_uploads_last_security_scan',
    ) as $option) {
        delete_option($option);
    }

    foreach (array('wshp_audit', 'wshp_integrity', 'wshp_ip_blocks', 'wshp_waf_events') as $table) {
        $wpdb->query('DROP TABLE IF EXISTS ' . $wpdb->prefix . $table); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
    }

    // Transitorios propios: primero recoger nombres para limpiar también la
    // caché de objetos persistente (Redis/Memcached), luego borrar de BD.
    $names = $wpdb->get_col($wpdb->prepare(
        "SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s",
        $wpdb->esc_like('_transient_wshp_') . '%'
    ));
    foreach ((array) $names as $name) {
        $transient = substr($name, strlen('_transient_'));
        delete_transient($transient);
        wp_cache_delete($name, 'options');
        wp_cache_delete('_transient_timeout_' . $transient, 'options');
    }
    $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like('_transient_wshp_') . '%', $wpdb->esc_like('_transient_timeout_wshp_') . '%'));

    // .htaccess de uploads: propio de cada sitio (basedir distinto en Multisite).
    require_once ABSPATH . 'wp-admin/includes/misc.php';
    $upload = wp_upload_dir(null, false);
    if (empty($upload['error']) && !empty($upload['basedir'])) {
        $file = trailingslashit($upload['basedir']) . '.htaccess';
        if (is_file($file) && is_writable($file)) {
            insert_with_markers($file, 'WSHP Upload PHP Protection', array());
        }
    }
}

/** Operaciones globales: una sola vez, fuera del bucle de sitios. */
function wshp_uninstall_global() {
    foreach (array(
        '_wshp_2fa_enabled',
        '_wshp_2fa_secret',
        '_wshp_2fa_pending_secret',
        '_wshp_2fa_recovery',
        '_wshp_2fa_last_counter',
    ) as $meta_key) {
        delete_metadata('user', 0, $meta_key, '', true);
    }
    require_once ABSPATH . 'wp-admin/includes/misc.php';
    $root = ABSPATH . '.htaccess';
    if (is_file($root) && is_writable($root)) {
        insert_with_markers($root, 'WSHP Sensitive Files Protection', array());
    }
}

if (is_multisite()) {
    $wshp_sites = get_sites(array('fields' => 'ids', 'number' => 0));
    foreach ((array) $wshp_sites as $wshp_blog_id) {
        switch_to_blog((int) $wshp_blog_id);
        wshp_uninstall_site();
        restore_current_blog();
    }
    wshp_uninstall_global();
} else {
    wshp_uninstall_site();
    wshp_uninstall_global();
}
