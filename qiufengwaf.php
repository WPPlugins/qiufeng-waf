<?php
/**
 * Plugin Name: Qiufeng WAF
 * Plugin URI: https://kyblog.cn/
 * Description: Application-layer firewall for WordPress: blocks SQL injection, XSS, path traversal, code execution, malicious uploads and scanners, with rate limiting, logging and email alerts.
 * Version:     2.0.8
 * Author: Qiufeng
 * Author URI: https://sq.kyblog.cn/
 * License: GPLv2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: qiufeng-waf
 */

if (!defined('ABSPATH')) {
    exit;
}

define('QIUFWA_WAF_VERSION', '2.0.8');
define('QIUFWA_WAF_FREE', true);
define('QIUFWA_WAF_FILE', __FILE__);
define('QIUFWA_WAF_DIR', plugin_dir_path(__FILE__));
define('QIUFWA_WAF_URL', plugin_dir_url(__FILE__));

/**
 * 核心代码位置：有 core.phar 就从 phar 里加载（混淆版），否则用 includes 目录（明文版）
 */
$qfWafPhar = QIUFWA_WAF_DIR . 'core.phar';
if (is_file($qfWafPhar)) {
    define('QIUFWA_WAF_CORE', 'phar://' . str_replace('\\', '/', $qfWafPhar) . '/');
} else {
    define('QIUFWA_WAF_CORE', QIUFWA_WAF_DIR);
}

require_once QIUFWA_WAF_CORE . 'includes/class-qf-input.php';
require_once QIUFWA_WAF_CORE . 'includes/class-qf-db.php';
require_once QIUFWA_WAF_CORE . 'includes/class-qf-rules.php';
require_once QIUFWA_WAF_CORE . 'includes/class-qf-engine.php';
require_once QIUFWA_WAF_CORE . 'includes/class-qf-admin.php';

/**
 * 启用插件：建表 + 写默认配置 + 注册授权面板
 */
register_activation_hook(__FILE__, ['QIUFWA_DB', 'install']);
register_activation_hook(__FILE__, ['QIUFWA_DB', 'defaultSettings']);

/**
 * 激活时清掉 2.0.0 遗留的定时任务（钩子名已改前缀）
 */
register_activation_hook(__FILE__, function () {
    foreach (['qf_waf_daily_cleanup', 'qf_waf_rules_sync', 'qf_waf_alert_cron'] as $legacyHook) {
        wp_clear_scheduled_hook($legacyHook);
    }
});

/**
 * 停用插件：保留数据，只清理定时任务
 */
register_deactivation_hook(__FILE__, function () {
    wp_clear_scheduled_hook('qiufwa_daily_cleanup');
});

/**
 * 每天清理一次过期日志
 */
add_action('qiufwa_daily_cleanup', ['QIUFWA_DB', 'cleanupLogs']);
/**
 * 自定义每分钟计划任务（用于发送告警邮件）
 */
add_filter('cron_schedules', function ($schedules) {
    if (!isset($schedules['qiufwa_minute'])) {
        $schedules['qiufwa_minute'] = ['interval' => 60, 'display' => '秋风WAF 每分钟'];
    }

    return $schedules;
});
add_action('qiufwa_alert_cron', ['QIUFWA_Alert', 'flush']);

/**
 * 每天自动同步规则库（付费版）
 */
add_action('qiufwa_rules_sync', function () {
    $settings = QIUFWA_DB::settings();
    if (empty($settings['rules_auto_sync'])) {
        return;
    }
    if (class_exists('QIUFWA_License')) {
        QIUFWA_License::fetchRules();
    }
});
add_action('init', function () {
    if (!wp_next_scheduled('qiufwa_rules_sync')) {
        wp_schedule_event(time() + 3600, 'daily', 'qiufwa_rules_sync');
    }

    if (!wp_next_scheduled('qiufwa_alert_cron')) {
        wp_schedule_event(time() + 60, 'qiufwa_minute', 'qiufwa_alert_cron');
    }

    if (!wp_next_scheduled('qiufwa_daily_cleanup')) {
        wp_schedule_event(time() + 3600, 'daily', 'qiufwa_daily_cleanup');
    }
});

/**
 * 防火墙主钩子：plugins_loaded 最早时机执行
 */

/**
 * 免费版授权信息（没有任何外部请求）
 */
function qiufwa_license_info(): array
{
    return [
        'ok' => true,
        'plan' => 'free',
        'plan_name' => '免费版',
        'exp' => 0,
        'domain' => '',
        'card' => '',
        'msg' => '',
        'days' => 0,
    ];
}
add_action('plugins_loaded', function () {
    QIUFWA_Engine::run();
}, 1);

/**
 * 后台菜单与设置
 */
add_action('admin_menu', ['QIUFWA_Admin', 'menu']);
add_action('admin_init', ['QIUFWA_Admin', 'registerSettings']);
add_action('admin_init', ['QIUFWA_Admin', 'handleActions']);
add_action('admin_enqueue_scripts', ['QIUFWA_Admin', 'assets']);

/* 工具页：保存 / 导出 / 清理 */
add_action('admin_post_qiufwa_tools_save', ['QIUFWA_Admin', 'handleToolsSave']);
add_action('admin_post_qiufwa_export', ['QIUFWA_Admin', 'handleExport']);
add_action('admin_post_qiufwa_cleanup', ['QIUFWA_Admin', 'handleCleanup']);
