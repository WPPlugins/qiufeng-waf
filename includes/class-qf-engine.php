<?php
/**
 * 请求引擎：黑白名单 → 授权 → CC → 规则 → 拦截
 */

if (!defined('ABSPATH')) {
    exit;
}

class QIUFWA_Engine
{
    private static $ran = false;

    public static function run(): void
    {
        if (self::$ran) {
            return;
        }
        self::$ran = true;

        // 命令行、WP-CLI、cron 不拦
        if (PHP_SAPI === 'cli' || (defined('WP_CLI') && WP_CLI) || (defined('DOING_CRON') && DOING_CRON)) {
            return;
        }

        try {
            $settings = QIUFWA_DB::settings();

            if (empty($settings['enabled'])) {
                return;
            }

            $method = strtoupper(sanitize_key(QIUFWA_Input::server('REQUEST_METHOD', 'GET')));
            $uri = (string) wp_parse_url(QIUFWA_Input::server('REQUEST_URI', '/'), PHP_URL_PATH);
            $uri = $uri === '' ? '/' : $uri;
            $query = QIUFWA_Input::server('QUERY_STRING');
            $ua = QIUFWA_Input::server('HTTP_USER_AGENT');
            $ip = self::ip($settings);
            $hasTables = QIUFWA_DB::hasTables();

            // 搜索引擎蜘蛛：跳过 CC 限速，规则照旧（防伪造 UA）
            $isSpider = !empty($settings['spider_allow']) && QIUFWA_Rules::isSpider($ua);


            // URL 白名单
            foreach (preg_split('/\r\n|\r|\n/', (string) $settings['whitelist_urls']) as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $pattern = '#' . $line . '#i';
                if (@preg_match($pattern, $uri) || @preg_match($pattern, $uri . '?' . $query)) {
                    return;
                }
            }

            // IP 白名单
            if (self::ipInList($ip, (string) $settings['ip_whitelist'])) {
                return;
            }

            // IP 黑名单 / 已封禁（免费版不启用）
            if (!defined('QIUFWA_WAF_FREE') && (self::ipInList($ip, (string) $settings['ip_blacklist']) || (($hasTables && !$isSpider) && QIUFWA_DB::isBanned($ip)))) {
                self::deny('ip_blacklist', 'IP 在黑名单中', $settings, $ip, $method, $uri, $ua);
                return;
            }

            // CC（支持按 URL 单独限速 + 累犯加重；免费版不启用）
            if (!defined('QIUFWA_WAF_FREE') && !$isSpider && !empty($settings['cc_enabled']) && $hasTables) {
                $window = max(10, (int) $settings['cc_window']);
                $limit = max(10, (int) $settings['cc_limit']);
                $ban = max(60, (int) $settings['cc_ban']);
                $hitLabel = '';

                foreach (preg_split('/\r\n|\r|\n/', (string) $settings['cc_paths']) as $line) {
                    $line = trim($line);
                    if ($line === '') {
                        continue;
                    }
                    $parts = array_map('trim', explode('|', $line));
                    if (count($parts) < 4) {
                        continue;
                    }
                    $regex = '#' . $parts[0] . '#i';
                    if (@preg_match($regex, $uri)) {
                        $window = max(5, (int) $parts[1]);
                        $limit = max(3, (int) $parts[2]);
                        $ban = max(60, (int) $parts[3]);
                        $hitLabel = '（' . $parts[0] . '）';
                        break;
                    }
                }

                // 智能模式：静态资源不计入 CC
                $skip = !empty($settings['cc_skip_static']) && self::isStatic($uri);

                if (!$skip && QIUFWA_DB::ccHit($ip, $window, $limit)) {
                    // 已通过 JS 挑战：清零计数并放行
                    $token = self::challengeToken($ip);
                    $got = QIUFWA_Input::cookie('qf_cc');

                    if (!empty($settings['cc_challenge']) && $got !== '' && hash_equals($token, $got)) {
                        QIUFWA_DB::ccClear($ip);
                    } elseif (!empty($settings['cc_challenge']) && QIUFWA_Input::get('qf_ch') === '') {
                        // 第一次超限：给挑战页
                        self::renderChallenge($ip);
                    } elseif (!empty($settings['cc_challenge']) && $got === '') {
                        // 带着 qf_ch 回来但仍没有 cookie：判定为不支持 JS 的客户端，直接封
                        if (!empty($settings['cc_escalate']) && function_exists('QIUFWA_DB::banCount')) {
                            $times = QIUFWA_DB::banCount($ip);
                            $ban = min(86400, $ban * (1 + min($times, 3)));
                        }
                        QIUFWA_DB::ban($ip, $ban);
                        self::deny('cc', sprintf('%d 秒内请求超过 %d 次%s', $window, $limit, $hitLabel), $settings, $ip, $method, $uri, $ua, 429);
                        return;
                    } else {
                        if (!empty($settings['cc_escalate']) && function_exists('QIUFWA_DB::banCount')) {
                            $times = QIUFWA_DB::banCount($ip);
                            $ban = min(86400, $ban * (1 + min($times, 3)));
                        }
                        QIUFWA_DB::ban($ip, $ban);
                        self::deny('cc', sprintf('%d 秒内请求超过 %d 次%s', $window, $limit, $hitLabel), $settings, $ip, $method, $uri, $ua, 429);
                        return;
                    }
                }
            }

            // 请求体（只读前 8KB）
            $body = '';
            if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
                $raw = @file_get_contents('php://input', false, null, 0, 8192);
                $body = is_string($raw) ? $raw : '';
            }

            $matched = QIUFWA_Rules::match($uri, $query, $body, $ua, $settings);
            if (!$matched) {
                $matched = QIUFWA_Rules::matchExtra($uri . '?' . $query, $settings, $ua);
            }

            if ($matched) {
                self::deny((string) $matched['rule'], (string) $matched['reason'], $settings, $ip, $method, $uri, $ua);
            }
        } catch (\Throwable $e) {
            // 任何异常都放行，绝不让防火墙把站点搞挂
        }
    }

    /** 取客户端 IP */
    public static function ip(array $settings): string
    {
        $candidates = [];

        if (!empty($settings['trust_proxy'])) {
            foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP'] as $key) {
                if (QIUFWA_Input::rawServer($key) !== '') {
                    $first = sanitize_text_field(wp_unslash(trim(explode(',', QIUFWA_Input::rawServer($key))[0])));
                    $candidates[] = $first;
                }
            }
        }

        $candidates[] = QIUFWA_Input::server('REMOTE_ADDR');

        foreach ($candidates as $ip) {
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
                return $ip;
            }
        }

        return '0.0.0.0';
    }

    /** IP 是否在列表里（支持 CIDR） */
    public static function ipInList(string $ip, string $list): bool
    {
        foreach (preg_split('/\r\n|\r|\n/', $list) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }

            if (strpos($line, '/') !== false) {
                [$subnet, $bits] = explode('/', $line, 2);
                if (self::ipInCidr($ip, $subnet, (int) $bits)) {
                    return true;
                }
                continue;
            }

            if ($ip === $line) {
                return true;
            }
        }

        return false;
    }

    private static function ipInCidr(string $ip, string $subnet, int $bits): bool
    {
        $ipLong = ip2long($ip);
        $netLong = ip2long($subnet);
        if ($ipLong === false || $netLong === false) {
            return false;
        }

        if (strpos($ip, ':') !== false || strpos($subnet, ':') !== false) {
            return false;
        }

        $mask = -1 << (32 - max(0, min(32, $bits)));
        return ($ipLong & $mask) === ($netLong & $mask);
    }

    /** 拦截：记录日志 + 发邮件 + 输出拦截页 */
    /** 静态资源 / 站点图标等，不计入 CC */
    private static function isStatic(string $uri): bool
    {
        if ($uri === '' || $uri === '/') {
            return false;
        }

        if (preg_match('#^/(favicon\.ico|robots\.txt|sitemap[^/]*\.xml|ads\.txt|manifest\.json|service-worker\.js)$#i', $uri)) {
            return true;
        }

        if (preg_match('#\.(css|js|mjs|map|png|jpe?g|gif|webp|svg|ico|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|ogg|pdf|zip)$#i', $uri)) {
            return true;
        }

        return (bool) preg_match('#^/wp-(content|includes)/#i', $uri);
    }

    /** 挑战令牌：按 IP + 小时生成 */
    private static function challengeToken(string $ip): string
    {
        $secret = wp_salt('auth');
        $bucket = (string) (int) floor(time() / 3600);

        return substr(hash_hmac('sha256', $ip . '|' . $bucket . '|qf', $secret), 0, 32);
    }

    /** JS 挑战页 */
    private static function renderChallenge(string $ip, int $retry = 0): void
    {
        $token = self::challengeToken($ip);
        $url = QIUFWA_Input::server('REQUEST_URI', '/');
        $url = str_replace(["\r", "\n"], '', $url);

        $next = $url;
        if ($retry === 0) {
            $next = $url . (strpos($url, '?') === false ? '?' : '&') . 'qf_ch=1';
        }

        if (!headers_sent()) {
            status_header(429);
            nocache_headers();
            header('Content-Type: text/html; charset=utf-8');
        }

        echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>正在验证您的浏览器</title><style>'
            . 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f6f8;'
            . 'font-family:-apple-system,"Microsoft YaHei",sans-serif;color:#333}'
            . '.b{background:#fff;padding:34px 40px;border-radius:12px;box-shadow:0 6px 30px rgba(0,0,0,.08);text-align:center;max-width:520px}'
            . 'h1{font-size:18px;margin:0 0 10px}p{color:#8792a4;font-size:13px;line-height:1.9;margin:0}'
            . '.spin{width:28px;height:28px;border:3px solid #e3e8ef;border-top-color:#2f7ac9;border-radius:50%;'
            . 'margin:0 auto 16px;animation:s 1s linear infinite}@keyframes s{to{transform:rotate(360deg)}}'
            . '</style></head><body><div class="b"><div class="spin"></div>'
            . '<h1>正在验证您的浏览器</h1><p>页面会自动跳转，请稍候。</p></div>'
            . '<script>(function(){try{document.cookie="qf_cc=' . esc_js($token) . '; path=/; max-age=7200";}catch(e){}'
            . 'setTimeout(function(){location.replace("' . esc_js($next) . '");},600);})();</script>'
            . '</body></html>';

        exit;
    }

    private static function deny(
        string $rule,
        string $reason,
        array $settings,
        string $ip,
        string $method,
        string $uri,
        string $ua,
        int $code = 403
    ): void {
        $observe = (($settings['mode'] ?? 'observe') !== 'block');

        try {
            QIUFWA_DB::log($ip, $method, $uri . ($query !== '' ? '?' . $query : ''), $ua, $rule, $observe ? 'observe' : 'block', $reason);
        } catch (\Throwable $e) {
            // 记日志失败也不能影响拦截
        }

        if ($observe) {
            return;
        }

        // 告警（免费版不启用）
        if (!defined('QIUFWA_WAF_FREE') && !empty($settings['alert_enabled']) && !empty($settings['alert_to'])) {
            QIUFWA_Alert::notify($settings, $rule, $reason, $ip, $uri, $ua);
        }

        self::render($code, $rule, $reason, $ip);
    }

    /** 拦截页 */
    private static function render(int $code, string $rule, string $reason, string $ip): void
    {
        if (!headers_sent()) {
            status_header((int) $code);
            nocache_headers();
            header('Content-Type: text/html; charset=utf-8');
        }

        $label = QIUFWA_Rules::labels()[$rule] ?? $rule;
        $siteName = get_bloginfo('name') ?: '本站';

        /* 拦截页文案可自定义：{ip} {rule} 占位符 */
        $blockTitle = trim((string) ($settings['block_title'] ?? ''));
        if ($blockTitle === '') {
            $blockTitle = '请求被安全策略拦截';
        }

        $blockMessage = trim((string) ($settings['block_message'] ?? ''));
        if ($blockMessage === '') {
            $blockMessage = '如果你是本站的正常访问者，请稍后再试或联系站长。';
        }

        $blockMessage = str_replace(
            ['{ip}', '{rule}'],
            [$ip, $label !== '' ? $label : $reason],
            $blockMessage
        );

        echo '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>请求被拦截 - 秋风WAF</title><style>'
            . 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;'
            . 'background:#f5f6f8;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif;color:#333}'
            . '.box{background:#fff;border-radius:10px;box-shadow:0 6px 30px rgba(0,0,0,.08);padding:36px 44px 40px;max-width:560px;text-align:center}'
            . 'h1{margin:0 0 10px;font-size:20px}p{margin:6px 0;font-size:13px;color:#888;line-height:1.7}'
            . '.code{font-size:44px;font-weight:700;color:#e74c3c;margin:0 0 6px}'
            . '.brand{display:inline-block;padding:5px 14px;border-radius:20px;background:#f2f4f7;color:#5b6675;font-size:12.5px;margin-bottom:14px}'
            . '.brand b{color:#2f7ac9}'
            . '@media (max-width:600px){.box{margin:0 16px;padding:28px 20px 32px}.code{font-size:38px}}'
            . '</style></head><body><div class="box">'
            . '<div class="brand">已被 <b>秋风WAF</b> 拦截</div>'
            . '<div class="code">' . (int) $code . '</div>'
            . '<h1>' . esc_html($blockTitle) . '</h1>'
            . '<p>原因：' . esc_html($label !== '' ? $label : $reason) . '</p>'
            . '<p>来源 IP：' . esc_html($ip) . '</p>'
            . '<p>' . esc_html($blockMessage) . '</p>'
            . '</div></body></html>';

        exit;
    }
}

/**
 * 邮件告警（用 WordPress 自带 wp_mail，省去 SMTP 配置）
 */
/**
 * 免费版不做任何外部通知：不发 HTTP、不建队列、不需要披露第三方服务。
 * 保留类名只是为了兼容旧设置里的引用。
 */
class QIUFWA_Alert
{
    public static function notify(array $settings, string $rule, string $reason, string $ip, string $uri, string $ua): void
    {
    }

    public static function flush(): void
    {
    }
}
