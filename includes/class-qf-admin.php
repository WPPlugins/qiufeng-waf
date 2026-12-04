<?php
/**
 * 后台：菜单、设置页、日志页、授权卡片
 */

if (!defined('ABSPATH')) {
    exit;
}

class QIUFWA_Admin
{
    const SLUG = 'qiufengwaf';

    public static function menu(): void
    {
        add_menu_page(
            '秋风WAF',
            '秋风WAF',
            'manage_options',
            self::SLUG,
            ['QIUFWA_Admin', 'renderLogs'],
            'dashicons-shield',
            58
        );

        add_submenu_page(
            self::SLUG,
            '拦截日志',
            '拦截日志',
            'manage_options',
            self::SLUG,
            ['QIUFWA_Admin', 'renderLogs']
        );

        add_submenu_page(
            self::SLUG,
            '秋风WAF 设置',
            '设置',
            'manage_options',
            self::SLUG . '-settings',
            ['QIUFWA_Admin', 'renderSettings']
        );

        add_submenu_page(
            self::SLUG,
            '工具与自检',
            '工具与自检',
            'manage_options',
            self::SLUG . '-tools',
            ['QIUFWA_Admin', 'renderTools']
        );
    }

    public static function assets(string $hook): void
    {
        if (strpos($hook, self::SLUG) === false) {
            return;
        }

        wp_enqueue_script(
            'qiufwa-admin',
            QIUFWA_WAF_URL . 'assets/admin.js',
            [],
            QIUFWA_WAF_VERSION,
            true
        );

        if (defined('QIUFWA_WAF_CSS') && QIUFWA_WAF_CSS !== '') {
            wp_register_style('qiufwa-admin', false, [], QIUFWA_WAF_VERSION);
            wp_enqueue_style('qiufwa-admin');
            wp_add_inline_style('qiufwa-admin', defined('QIUFWA_WAF_CSS_B64') ? base64_decode(QIUFWA_WAF_CSS) : QIUFWA_WAF_CSS);
            return;
        }

        wp_enqueue_style('qiufwa-admin', QIUFWA_WAF_URL . 'assets/admin.css', [], QIUFWA_WAF_VERSION);
    }

    /** 设置页注册（用 options.php 保存） */
    public static function registerSettings(): void
    {
        register_setting('qiufwa_group', QIUFWA_DB::OPTION, ['sanitize_callback' => ['QIUFWA_Admin', 'sanitize']]);
    }

    public static function sanitize($input): array
    {
        $old = QIUFWA_DB::settings();
        $data = $old;

        $data['enabled'] = empty($input['enabled']) ? 0 : 1;
        $data['mode'] = (($input['mode'] ?? 'observe') === 'block') ? 'block' : 'observe';
        $data['rules'] = array_values(array_filter((array) ($input['rules'] ?? [])));

        foreach (['whitelist_urls', 'ip_whitelist', 'ip_blacklist', 'ua_blacklist', 'sensitive_words'] as $key) {
            $data[$key] = trim((string) ($input[$key] ?? ''));
        }

        $data['cc_enabled'] = empty($input['cc_enabled']) ? 0 : 1;
        $data['cc_window'] = max(10, (int) ($input['cc_window'] ?? 60));
        $data['cc_limit'] = max(10, (int) ($input['cc_limit'] ?? 120));
        $data['cc_ban'] = max(60, (int) ($input['cc_ban'] ?? 7200));

        $data['alert_enabled'] = empty($input['alert_enabled']) ? 0 : 1;
        $data['alert_to'] = sanitize_email((string) ($input['alert_to'] ?? ''));
        $data['alert_interval'] = max(1, (int) ($input['alert_interval'] ?? 10));

        $data['trust_proxy'] = empty($input['trust_proxy']) ? 0 : 1;
        $data['log_enabled'] = empty($input['log_enabled']) ? 0 : 1;
        $data['log_keep_days'] = max(1, min(365, (int) ($input['log_keep_days'] ?? 90)));

        $data['alert_channels'] = array_values(array_intersect(
            (array) ($input['alert_channels'] ?? []),
            ['mail']
        ));
        if (empty($data['alert_channels'])) {
            $data['alert_channels'] = ['mail'];
        }

        foreach (['alert_cc'] as $key) {
            $data[$key] = trim((string) ($input[$key] ?? ''));
        }

        $data['cc_paths'] = trim((string) ($input['cc_paths'] ?? ''));
        $data['cc_escalate'] = empty($input['cc_escalate']) ? 0 : 1;
        $data['custom_rules'] = trim((string) ($input['custom_rules'] ?? ''));
        $data['rules_auto_sync'] = empty($input['rules_auto_sync']) ? 0 : 1;


        return $data;
    }

    /** 处理面板动作（POST） */
    public static function handleActions(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        // 只在秋风WAF 自己的页面处理，且在输出前（admin_init）执行
        $page = sanitize_key(QIUFWA_Input::get('page'));
        if (!in_array($page, [self::SLUG, self::SLUG . '-settings'], true)) {
            return;
        }

        QIUFWA_DB::ensureTables();

        $action = sanitize_key(QIUFWA_Input::post('qf_action'));

        if ($action === '') {
            return;
        }

        check_admin_referer('qiufwa_action');

        $flash = '';

        if ($action === 'export') {
            self::sendCsv(QIUFWA_DB::exportRows());
        }

        if ($action === 'sync_rules') {
            $res = QIUFWA_License::fetchRules();
            $flash = $res['message'];
        } elseif (in_array($action, ['license_activate', 'license_check', 'license_sync_key', 'license_rebind'], true)) {
            $flash = '免费版无需授权，所有功能已开启';
        } elseif ($action === 'mode') {
            $mode = sanitize_key(QIUFWA_Input::post('mode'));
            if (in_array($mode, ['observe', 'block'], true)) {
                $settings = QIUFWA_DB::settings();
                $settings['mode'] = $mode;
                QIUFWA_DB::saveSettings($settings);
                $flash = '运行模式已切换为：' . ($mode === 'block' ? '拦截模式' : '观察模式');
            }
        } elseif ($action === 'clear') {
            QIUFWA_DB::clearLogs();
            $flash = '日志已清空';
        } elseif ($action === 'ban' && QIUFWA_Input::post('ip') !== '') {
            $reqIp = QIUFWA_Input::post('ip');

            if (filter_var($reqIp, FILTER_VALIDATE_IP)) {
                QIUFWA_DB::ban($reqIp, 86400);
                $flash = '已封禁 ' . $reqIp . ' 24 小时';
            } else {
                $flash = 'IP 格式不正确，未封禁';
            }
        } elseif ($action === 'unban' && QIUFWA_Input::post('ip') !== '') {
            $reqIp = QIUFWA_Input::post('ip');

            if (filter_var($reqIp, FILTER_VALIDATE_IP)) {
                QIUFWA_DB::unban($reqIp);
                $flash = '已解封 ' . $reqIp;
            } else {
                $flash = 'IP 格式不正确，未解封';
            }
        }

        if ($flash !== '') {
            set_transient('qiufwa_flash', $flash, 60);
        }

        $redirect = in_array($action, ['clear', 'ban', 'unban', 'export'], true)
            ? admin_url('admin.php?page=' . self::SLUG)
            : admin_url('admin.php?page=' . self::SLUG . '-settings');

        wp_safe_redirect($redirect);
        exit;
    }

    /** 日志页 */
    public static function renderLogs(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        $license = qiufwa_license_info();
        $settings = QIUFWA_DB::settings();
        $stats = QIUFWA_DB::stats();
        $page = max(1, absint(QIUFWA_Input::get('paged', '1')));
        $rule = QIUFWA_Input::get('rule');
        $logs = QIUFWA_DB::logs($page, 20, $rule);
        $pages = max(1, (int) ceil($logs['total'] / 20));
        $labels = QIUFWA_Rules::labels();
        $flash = get_transient('qiufwa_flash');
        delete_transient('qiufwa_flash');

        $tab = 'logs';
        include QIUFWA_WAF_CORE . 'includes/views/panel.php';
    }

    /** 设置页 */
    public static function renderSettings(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        $license = qiufwa_license_info();
        $settings = QIUFWA_DB::settings();
        $labels = QIUFWA_Rules::labels();
        $flash = get_transient('qiufwa_flash');
        delete_transient('qiufwa_flash');

        $tab = 'settings';
        include QIUFWA_WAF_CORE . 'includes/views/settings.php';
    }

    /** 工具与自检页 */
    public static function renderTools(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }

        $settings = QIUFWA_DB::settings();
        $flash = get_transient('qiufwa_flash');
        delete_transient('qiufwa_flash');

        $checks = self::runChecks($settings);

        $tab = 'tools';
        include QIUFWA_WAF_CORE . 'includes/views/tools.php';
    }

    /**
     * 自检项：表、写入、规则、模式、IP 判定
     */
    public static function runChecks(array $settings): array
    {
        $checks = [];

        $checks[] = [
            'name' => '日志表',
            'ok'   => QIUFWA_DB::hasTables(),
            'note' => QIUFWA_DB::hasTables() ? '数据表已创建' : '数据表缺失，停用再启用插件即可重建',
        ];

        $checks[] = [
            'name' => '规则启用',
            'ok'   => !empty($settings['rules']) && is_array($settings['rules']),
            'note' => '已启用 ' . count((array) ($settings['rules'] ?? [])) . ' 组规则',
        ];

        $checks[] = [
            'name' => '防护模式',
            'ok'   => ($settings['mode'] ?? 'off') === 'block',
            'note' => ($settings['mode'] ?? 'off') === 'block'
                ? '拦截模式：命中即返回 403'
                : '观察模式：只记录不拦截，确认无误伤后到设置页切换',
        ];

        $checks[] = [
            'name' => '总开关',
            'ok'   => !empty($settings['enabled']),
            'note' => !empty($settings['enabled']) ? '插件生效中' : '插件已停用',
        ];

        $checks[] = [
            'name' => '日志保留',
            'ok'   => (int) ($settings['log_keep_days'] ?? 0) > 0,
            'note' => '保留 ' . (int) ($settings['log_keep_days'] ?? 0) . ' 天',
        ];

        $checks[] = [
            'name' => '代理信任',
            'ok'   => true,
            'note' => !empty($settings['trust_proxy'])
                ? '已开启（站点在 CDN / 反向代理后面）'
                : '未开启（直接用 REMOTE_ADDR 判定来源 IP）',
        ];

        return $checks;
    }

    /** 保存工具页设置 */
    public static function handleToolsSave(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die('权限不足');
        }
        check_admin_referer('qiufwa_tools');

        $input = $_POST;
        $settings = QIUFWA_DB::settings();

        $settings['log_keep_days'] = max(1, min(3650, (int) ($input['log_keep_days'] ?? 90)));
        $settings['block_title'] = sanitize_text_field((string) ($input['block_title'] ?? ''));
        $settings['block_message'] = sanitize_textarea_field((string) ($input['block_message'] ?? ''));

        QIUFWA_DB::saveSettings($settings);

        set_transient('qiufwa_flash', '设置已保存', 60);
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '-tools'));
        exit;
    }

    /** 统一输出 CSV（内存拼接，不用文件句柄） */
    private static function sendCsv(array $rows): void
    {
        $lines = [];
        $lines[] = implode(',', array_map([self::class, 'csvCell'], ['time', 'ip', 'method', 'rule', 'action', 'uri', 'user_agent']));

        foreach ($rows as $row) {
            $lines[] = implode(',', array_map([self::class, 'csvCell'], [
                wp_date('Y-m-d H:i:s', (int) ($row['created'] ?? 0)),
                (string) ($row['ip'] ?? ''),
                (string) ($row['method'] ?? ''),
                (string) ($row['rule'] ?? ''),
                (string) ($row['action'] ?? ''),
                (string) ($row['uri'] ?? ''),
                (string) ($row['ua'] ?? ''),
            ]));
        }

        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="qiufengwaf-logs-' . gmdate('Ymd-His') . '.csv"');
        header('X-Content-Type-Options: nosniff');

        /* CSV 下载内容，单元格已在 csvCell() 清洗 */
        echo "\xEF\xBB\xBF" . implode("\r\n", $lines); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
        exit;
    }

    /** CSV 单元格：去掉标签、防公式注入、加引号 */
    private static function csvCell(string $value): string
    {
        $value = wp_strip_all_tags($value);
        $value = str_replace(["\r", "\n"], ' ', $value);

        /* 防 CSV 公式注入 */
        if ($value !== '' && in_array($value[0], ['=', '+', '-', '@', "\t"], true)) {
            $value = "'" . $value;
        }

        return '"' . str_replace('"', '""', $value) . '"';
    }

    /** 导出日志 CSV */
    public static function handleExport(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die('权限不足');
        }
        check_admin_referer('qiufwa_export');

        self::sendCsv(QIUFWA_DB::exportRows(50000));
    }
    /** 立即清理过期日志 */
    public static function handleCleanup(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die('权限不足');
        }
        check_admin_referer('qiufwa_cleanup');

        QIUFWA_DB::cleanupLogs();

        set_transient('qiufwa_flash', '已按保留天数清理日志', 60);
        wp_safe_redirect(admin_url('admin.php?page=' . self::SLUG . '-tools'));
        exit;
    }
}
