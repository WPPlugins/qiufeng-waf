<?php
/**
 * 数据层：配置读写、日志、IP 计数与封禁
 */

if (!defined('ABSPATH')) {
    exit;
}

class QIUFWA_DB
{
    const OPTION = 'qiufwa_settings';
    const OPTION_LICENSE = 'qiufwa_license';

    /** 建表 */
    public static function install(): void
    {
        global $wpdb;

        $charset = $wpdb->get_charset_collate();
        $log = $wpdb->prefix . 'qiufwa_log';
        $ip = $wpdb->prefix . 'qiufwa_ip';

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        dbDelta("CREATE TABLE {$log} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip varchar(64) NOT NULL DEFAULT '',
            method varchar(10) NOT NULL DEFAULT '',
            uri varchar(500) NOT NULL DEFAULT '',
            ua varchar(255) NOT NULL DEFAULT '',
            rule varchar(32) NOT NULL DEFAULT '',
            action varchar(16) NOT NULL DEFAULT 'block',
            reason varchar(255) NOT NULL DEFAULT '',
            created int(11) NOT NULL DEFAULT 0,
            PRIMARY KEY  (id),
            KEY created (created),
            KEY ip (ip),
            KEY rule (rule)
        ) {$charset};");

        dbDelta("CREATE TABLE {$ip} (
            id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
            ip varchar(64) NOT NULL DEFAULT '',
            num int(11) NOT NULL DEFAULT 0,
            window_start int(11) NOT NULL DEFAULT 0,
            ban_until int(11) NOT NULL DEFAULT 0,
            ban_count int(11) NOT NULL DEFAULT 0,
            last_hit int(11) NOT NULL DEFAULT 0,
            PRIMARY KEY  (id),
            UNIQUE KEY ip (ip)
        ) {$charset};");
    }

    /** 默认配置 */
    public static function defaultSettings(): void
    {
        $current = get_option(self::OPTION, null);

        /* 2.0.0 用的旧选项名，升级时迁移一次，避免用户配置丢失 */
        if ((!is_array($current) || empty($current))) {
            $legacy = get_option('qf_waf_settings', null);
            if (is_array($legacy) && !empty($legacy)) {
                update_option(self::OPTION, $legacy);
                $current = $legacy;
            }
        }

        if (is_array($current) && !empty($current)) {
            return;
        }

        $nl = "\n";
        $defaults = [
            'enabled' => 1,
            'spider_allow' => 1,
            'mode' => 'observe',
            'rules' => ['sqli', 'xss', 'traversal', 'rce', 'upload', 'scanner', 'sensitive_path', 'sensitive_word', 'ip_blacklist', 'xmlrpc'],
            'whitelist_urls' => '^/wp-admin/' . $nl . '^/wp-login\.php' . $nl . '^/wp-cron\.php' . $nl . '^/wp-json/' . $nl . '^/wp-content/',
            'ip_whitelist' => '',
            'ip_blacklist' => '',
            'ua_blacklist' => '',
            'sensitive_words' => '',
            'cc_enabled' => 1,
            'cc_window' => 60,
            'cc_limit' => 120,
            'cc_ban' => 7200,
            'alert_enabled' => 0,
            'alert_to' => get_option('admin_email', ''),
            'alert_interval' => 10,
            'trust_proxy' => 0,
            'log_keep_days' => 90,
            'alert_channels' => ['mail'],
            'alert_cc' => '',
            'cc_paths' => '',
            'cc_escalate' => 1,
            'cc_smart' => 1,
            'cc_challenge' => 1,
            'cc_skip_static' => 1,
            'custom_rules' => '',
            'rules_auto_sync' => 1,
            'license_api' => '',
            'license_pubkey' => '',
            'block_title' => '',
            'block_message' => '',
        ];

        update_option(self::OPTION, $defaults);
    }

    /** 读取配置（合并默认值） */
    public static function settings(): array
    {
        $saved = get_option(self::OPTION, []);
        $defaults = [
            'enabled' => 1,
            'spider_allow' => 1,
            'mode' => 'observe',
            'rules' => [],
            'whitelist_urls' => '',
            'ip_whitelist' => '',
            'ip_blacklist' => '',
            'ua_blacklist' => '',
            'sensitive_words' => '',
            'cc_enabled' => 1,
            'cc_window' => 60,
            'cc_limit' => 120,
            'cc_ban' => 7200,
            'alert_enabled' => 0,
            'alert_to' => '',
            'alert_interval' => 10,
            'trust_proxy' => 0,
            'log_keep_days' => 90,
            'alert_channels' => ['mail'],
            'alert_cc' => '',
            'cc_paths' => '',
            'cc_escalate' => 1,
            'cc_smart' => 1,
            'cc_challenge' => 1,
            'cc_skip_static' => 1,
            'custom_rules' => '',
            'rules_auto_sync' => 1,
            'license_api' => '',
            'license_pubkey' => '',
            'block_title' => '',
            'block_message' => '',
        ];

        $settings = array_merge($defaults, is_array($saved) ? $saved : []);
        $settings['rules'] = is_array($settings['rules']) ? $settings['rules'] : [];

        if (defined('QIUFWA_WAF_FREE')) {
            $settings['rules'] = array_values(array_intersect($settings['rules'], ['sqli', 'xss', 'scanner', 'sensitive_path']));
            $settings['log_keep_days'] = 7;
        }

        return $settings;
    }

    public static function saveSettings(array $data): void
    {
        update_option(self::OPTION, $data);
    }

    /** 写日志 */
    public static function log(string $ip, string $method, string $uri, string $ua, string $rule, string $action, string $reason): void
    {
        global $wpdb;

        if (!self::hasTables()) {
            return;
        }

        $settings = self::settings();
        if (empty($settings['log_enabled'])) {
            return;
        }

        $wpdb->insert($wpdb->prefix . 'qiufwa_log', [
            'ip' => substr($ip, 0, 64),
            'method' => substr($method, 0, 10),
            'uri' => substr($uri, 0, 500),
            'ua' => substr($ua, 0, 255),
            'rule' => substr($rule, 0, 32),
            'action' => $action,
            'reason' => substr($reason, 0, 255),
            'created' => time(),
        ]);
    }

    /** 近 N 天统计 */
    public static function stats(): array
    {
        global $wpdb;
        self::ensureTables();
        $log = $wpdb->prefix . 'qiufwa_log';
        $today = strtotime('today');

        return [
            'today' => (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$log} WHERE created >= %d", $today)),
            'total' => (int) $wpdb->get_var("SELECT COUNT(*) FROM {$log}"),
            'ips_today' => (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(DISTINCT ip) FROM {$log} WHERE created >= %d", $today)),
            'by_rule' => $wpdb->get_results($wpdb->prepare("SELECT rule, COUNT(*) AS num FROM {$log} WHERE created >= %d GROUP BY rule ORDER BY num DESC", $today), ARRAY_A),
            'by_ip' => $wpdb->get_results($wpdb->prepare("SELECT ip, COUNT(*) AS num FROM {$log} WHERE created >= %d GROUP BY ip ORDER BY num DESC LIMIT 10", $today), ARRAY_A),
        ];
    }

    /** 分页读取日志 */
    public static function logs(int $page = 1, int $perPage = 20, string $rule = ''): array
    {
        global $wpdb;
        self::ensureTables();
        $log = $wpdb->prefix . 'qiufwa_log';
        $offset = max(0, ($page - 1) * $perPage);

        if ($rule !== '') {
            $total = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$log} WHERE rule = %s", $rule));
            $rows = $wpdb->get_results(
                $wpdb->prepare("SELECT * FROM {$log} WHERE rule = %s ORDER BY id DESC LIMIT %d, %d", $rule, $offset, $perPage),
                ARRAY_A
            );
        } else {
            $total = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$log}");
            $rows = $wpdb->get_results(
                $wpdb->prepare("SELECT * FROM {$log} ORDER BY id DESC LIMIT %d, %d", $offset, $perPage),
                ARRAY_A
            );
        }

        return ['total' => $total, 'list' => $rows ?: []];
    }

    public static function clearLogs(): void
    {
        global $wpdb;
        $wpdb->query("TRUNCATE TABLE {$wpdb->prefix}qiufwa_log");
    }

    public static function cleanupLogs(): void
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare(
            "DELETE FROM {$wpdb->prefix}qiufwa_log WHERE created < %d",
            time() - max(1, (int) (self::settings()['log_keep_days'] ?? 90)) * 86400
        ));
    }

    /** CC 计数：返回 true 表示本次应拦截 */
    public static function ccHit(string $ip, int $window, int $limit): bool
    {
        global $wpdb;
        $table = $wpdb->prefix . 'qiufwa_ip';
        $now = time();

        $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$table} WHERE ip = %s", $ip), ARRAY_A);

        if (!$row) {
            $wpdb->insert($table, ['ip' => $ip, 'num' => 1, 'window_start' => $now, 'last_hit' => $now, 'ban_until' => 0]);
            return false;
        }

        if (!empty($row['ban_until']) && (int) $row['ban_until'] > $now) {
            return true;
        }

        if ((int) $row['window_start'] < $now - $window) {
            $wpdb->update($table, ['num' => 1, 'window_start' => $now, 'last_hit' => $now], ['ip' => $ip]);
            return false;
        }

        $num = (int) $row['num'] + 1;
        $wpdb->update($table, ['num' => $num, 'last_hit' => $now], ['ip' => $ip]);

        return $num > $limit;
    }

    public static function ban(string $ip, int $seconds): void
    {
        global $wpdb;
        self::ensureIpColumns();
        $table = $wpdb->prefix . 'qiufwa_ip';
        $until = time() + $seconds;

        $row = $wpdb->get_row($wpdb->prepare("SELECT * FROM {$table} WHERE ip = %s", $ip), ARRAY_A);

        if ($row) {
            $wpdb->update($table, [
                'ban_until' => $until,
                'num' => 0,
                'window_start' => time(),
                'ban_count' => (int) ($row['ban_count'] ?? 0) + 1,
            ], ['ip' => $ip]);
        } else {
            $wpdb->insert($table, [
                'ip' => $ip,
                'num' => 0,
                'window_start' => time(),
                'ban_until' => $until,
                'last_hit' => time(),
                'ban_count' => 1,
            ]);
        }
    }

    public static function unban(string $ip): void
    {
        global $wpdb;
        $wpdb->update($wpdb->prefix . 'qiufwa_ip', ['ban_until' => 0, 'num' => 0], ['ip' => $ip]);
    }

    public static function isBanned(string $ip): bool
    {
        global $wpdb;
        $until = (int) $wpdb->get_var($wpdb->prepare(
            "SELECT ban_until FROM {$wpdb->prefix}qiufwa_ip WHERE ip = %s",
            $ip
        ));

        return $until > time();
    }

    /**
     * 数据表自愈：表不存在就建（不依赖插件激活钩子）
     */
    public static function ensureTables(): void
    {
        static $checked = false;
        if ($checked) {
            return;
        }
        $checked = true;

        try {
            global $wpdb;
            $log = $wpdb->prefix . 'qiufwa_log';
            $ip = $wpdb->prefix . 'qiufwa_ip';

            $prev = $wpdb->suppress_errors(true);
            try {
                $wpdb->query("ALTER TABLE {$ip} ADD COLUMN ban_count int(11) NOT NULL DEFAULT 0");
            } catch (\Throwable $e) {
            }

            $has = $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $log));
            $wpdb->suppress_errors($prev);

            if ($has === $log) {
                return;
            }

            self::install();
            update_option('qiufwa_tables_at', time());
        } catch (\Throwable $e) {
        }
    }

    /**
     * 数据表是否就绪（带请求内缓存）
     */
    public static function hasTables(): bool
    {
        static $ok = null;
        if ($ok !== null) {
            return $ok;
        }

        $prev = true;
        try {
            global $wpdb;
            $prev = $wpdb->suppress_errors(true);
            $log = $wpdb->prefix . 'qiufwa_log';
            $ok = ($wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $log)) === $log);
        } catch (\Throwable $e) {
            $ok = false;
        } finally {
            if (isset($wpdb)) {
                $wpdb->suppress_errors($prev);
            }
        }

        return $ok;
    }

    /** 导出全部日志（CSV 用） */
    public static function exportRows(int $limit = 50000): array
    {
        global $wpdb;
        self::ensureTables();
        $log = $wpdb->prefix . 'qiufwa_log';

        return (array) $wpdb->get_results(
            $wpdb->prepare("SELECT created, ip, method, rule, action, uri, ua FROM {$log} ORDER BY id DESC LIMIT %d", $limit),
            ARRAY_A
        );
    }

    /** 统计某 IP 近期封禁次数（累犯加重用） */
    public static function banCount(string $ip): int
    {
        global $wpdb;
        self::ensureIpColumns();
        $table = $wpdb->prefix . 'qiufwa_ip';
        $n = (int) $wpdb->get_var($wpdb->prepare("SELECT ban_count FROM {$table} WHERE ip = %s", $ip));

        return $n;
    }

    /**
     * IP 表补列（幂等），不打印数据库错误
     */
    public static function ensureIpColumns(): void
    {
        static $done = false;
        if ($done) {
            return;
        }
        $done = true;

        try {
            global $wpdb;
            $table = $wpdb->prefix . 'qiufwa_ip';
            $prev = $wpdb->suppress_errors(true);
            $wpdb->query("ALTER TABLE {$table} ADD COLUMN ban_count int(11) NOT NULL DEFAULT 0");
            $wpdb->suppress_errors($prev);
        } catch (\Throwable $e) {
        }
    }

    /** 清零某 IP 的计数（通过挑战后调用） */
    public static function ccClear(string $ip): void
    {
        global $wpdb;
        try {
            $wpdb->update($wpdb->prefix . 'qiufwa_ip', ['num' => 0, 'window_start' => time()], ['ip' => $ip]);
        } catch (\Throwable $e) {
        }
    }
}
