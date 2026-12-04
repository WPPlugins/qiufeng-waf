<?php
/**
 * 规则引擎：与 Typecho 版保持一致的规则集
 */

if (!defined('ABSPATH')) {
    exit;
}

class QIUFWA_Rules
{
    public static function labels(): array
    {
        return [
            'ip_blacklist' => 'IP 黑名单',
            'rate' => '频率超限',
            'cc' => 'CC 防护',
            'sqli' => 'SQL 注入',
            'xss' => 'XSS 跨站脚本',
            'traversal' => '目录穿越 / 文件包含',
            'rce' => '命令执行 / 代码执行',
            'upload' => '恶意脚本上传',
            'scanner' => '扫描器 UA',
            'sensitive_path' => '敏感路径探测',
            'xmlrpc' => 'XML-RPC 封锁',
            'empty_ua' => '空 UA 拦截',
            'custom' => '自定义规则',
            'remote' => '规则库',
            'sensitive_word' => '敏感词',
        ];
    }

    /**
     * 匹配请求
     *
     * @return array|null ['rule'=>..., 'reason'=>...]
     */
    public static function match(string $uri, string $query, string $body, string $ua, array $settings): ?array
    {
        $enabled = (array) ($settings['rules'] ?? []);
        $target = $uri . '?' . $query;

        // 原始 + 解码一次 + 解码两次，防止 URL 编码绕过
        $decoded1 = urldecode($target);
        $decoded2 = urldecode($decoded1);

        $hit = static function (string $pattern) use ($target, $decoded1, $decoded2): bool {
            foreach ([$target, $decoded1, $decoded2] as $subject) {
                if ($subject !== '' && @preg_match($pattern, $subject)) {
                    return true;
                }
            }
            return false;
        };

        if (in_array('ip_blacklist', $enabled, true) && !empty($settings['ip_blacklist'])) {
            // IP 黑名单在引擎里判断，这里跳过
        }

        if (in_array('xmlrpc', $enabled, true) && preg_match('#(?:^|/)xmlrpc\.php$#i', $uri)) {
            return ['rule' => 'xmlrpc', 'reason' => 'XML-RPC 接口已封锁'];
        }

        if (in_array('empty_ua', $enabled, true) && trim($ua) === '') {
            return ['rule' => 'empty_ua', 'reason' => '空 User-Agent'];
        }

        if (in_array('scanner', $enabled, true)) {
            $custom = trim((string) ($settings['ua_blacklist'] ?? ''));
            $pattern = '/(?:sqlmap|nikto|nmap|masscan|wpscan|dirbuster|gobuster|dirsearch|acunetix|nessus|openvas|zgrab|whatweb|'
                . 'w3af|netsparker|appscan|wfuzz|ffuf|nuclei|zgrab|xray|goby|shodan|censys|python-requests|go-http-client)/i';
            if (preg_match($pattern, $ua)) {
                return ['rule' => 'scanner', 'reason' => '扫描器 UA'];
            }
            if ($custom !== '') {
                foreach (preg_split('/\r\n|\r|\n/', $custom) as $word) {
                    $word = trim($word);
                    if ($word !== '' && stripos($ua, $word) !== false) {
                        return ['rule' => 'scanner', 'reason' => 'UA 黑名单：' . $word];
                    }
                }
            }
        }

        if (in_array('sqli', $enabled, true)) {
            $pattern = '/(?:\bunion\b[\s\S]{0,20}\bselect\b|\bselect\b[\s\S]{0,40}\bfrom\b\s|information_schema|'
                . '\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bload_file\s*\(|\binto\s+(?:out|dump)file\b|'
                . '\bupdatexml\s*\(|\bextractvalue\s*\(|\bconcat\s*\(\s*0x|\bwaitfor\s+delay\b)/i';
            if ($hit($pattern) || ($body !== '' && (preg_match($pattern, $body) || preg_match($pattern, urldecode($body))))) {
                return ['rule' => 'sqli', 'reason' => '疑似 SQL 注入'];
            }

            $blind = '/(?:\b(?:and|or)\s+(?:\d+|[\'"][^\'"]{0,20}[\'"])\s*(?:=|<>|!=|<|>)\s*(?:\d+|[\'"][^\'"]{0,20}[\'"])'
                . '|\'\s*(?:or|and)\s+\'|\b(?:order\s+by|group\s+by|having)\s+\d+)'
                . '|(?:%27|%22)\s*(?:or|and)/i';
            if ($hit($blind)) {
                return ['rule' => 'sqli', 'reason' => '疑似 SQL 注入（布尔盲注）'];
            }
        }

        if (in_array('xss', $enabled, true)) {
            $pattern = '/(?:<\s*script|%3c\s*script|javascript\s*:|on(?:error|load|click|mouseover|focus)\s*=|'
                . 'document\.cookie|<\s*iframe|<\s*svg[^>]+onload)/i';
            if ($hit($pattern)) {
                return ['rule' => 'xss', 'reason' => '疑似 XSS 攻击'];
            }
        }

        if (in_array('traversal', $enabled, true)) {
            $pattern = '/(?:\.\.\/|\.\.\\\\|%2e%2e%2f|%252e%252e|etc\/passwd|php:\/\/|data:\/\/|expect:\/\/|phar:\/\/)/i';
            if ($hit($pattern)) {
                return ['rule' => 'traversal', 'reason' => '疑似目录穿越 / 文件包含'];
            }
        }

        if (in_array('rce', $enabled, true)) {
            $pattern = '/(?:\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|phpinfo)\s*\(|'
                . '\$\{jndi:|Runtime\.getRuntime\(\)\.exec|\$\(\s*[\w\/\.\-]{1,40}\s*\)|`[^`\r\n]{1,60}`)/i';
            if ($hit($pattern)) {
                return ['rule' => 'rce', 'reason' => '疑似命令执行'];
            }
        }

        if (in_array('upload', $enabled, true)) {
            $pattern = '/\.(?:php\d?|phtml|phar)\.(?:jpe?g|png|gif|zip|txt|pdf)\b'
                . '|\.(?:jpe?g|png|gif)\.(?:php\d?|phtml)\b/i';
            if ($hit($pattern)) {
                return ['rule' => 'upload', 'reason' => '疑似恶意文件上传'];
            }
        }

        if (in_array('sensitive_path', $enabled, true)) {
            $pattern = '#(?:^|/)(?:\.env|\.git|\.svn|\.htaccess|wp-config\.php\.bak|xmlrpc\.php|phpmyadmin|adminer\.php|'
                . 'config\.inc\.php|\.DS_Store|composer\.json|package\.json)(?:$|/)#i';
            if ($hit($pattern)) {
                return ['rule' => 'sensitive_path', 'reason' => '敏感路径探测'];
            }
        }

        if (in_array('sensitive_word', $enabled, true) && !empty($settings['sensitive_words']) && $body !== '') {
            foreach (preg_split('/\r\n|\r|\n/', (string) $settings['sensitive_words']) as $word) {
                $word = trim($word);
                if ($word !== '' && mb_stripos($body, $word) !== false) {
                    return ['rule' => 'sensitive_word', 'reason' => '正文包含敏感词：' . $word];
                }
            }
        }

        return null;
    }

    /**
     * 自定义规则 + 远程规则（付费版）
     * 行格式：标签|正则
     */
    public static function matchExtra(string $target, array $settings, string $ua = ''): ?array
    {
        $custom = trim((string) ($settings['custom_rules'] ?? ''));
        if ($custom !== '') {
            foreach (preg_split('/\r\n|\r|\n/', $custom) as $line) {
                $line = trim($line);
                if ($line === '' || strpos($line, '|') === false) {
                    continue;
                }
                [$label, $pattern] = explode('|', $line, 2);
                $pattern = trim($pattern);
                if ($pattern === '') {
                    continue;
                }
                $regex = '#' . $pattern . '#i';
                if (@preg_match($regex, $target) || ($ua !== '' && @preg_match($regex, $ua))) {
                    return ['rule' => 'custom', 'reason' => '自定义规则：' . trim($label)];
                }
            }
        }

        $remote = get_option('qiufwa_remote_rules', []);
        if (is_array($remote) && !empty($remote['rules'])) {
            foreach ((array) $remote['rules'] as $row) {
                $pattern = (string) ($row['pattern'] ?? '');
                if ($pattern === '') {
                    continue;
                }
                $regex = '#' . $pattern . '#i';
                if (@preg_match($regex, $target) || ($ua !== '' && @preg_match($regex, $ua))) {
                    return ['rule' => 'remote', 'reason' => '规则库：' . (string) ($row['label'] ?? '远程规则')];
                }
            }
        }

        return null;
    }

    /** 主流搜索引擎蜘蛛 */
    public static function isSpider(string $ua): bool
    {
        if ($ua === '') {
            return false;
        }

        $pattern = '/(googlebot|google-inspectiontool|storebot-google|baiduspider|bingbot|bingpreview|msnbot|adidxbot|'
            . '360spider|haosouspider|sogou\s+(web|inst|news)\s+spider|yisouspider|'
            . 'yandex(bot|images|mobilebot)|duckduckbot|applebot|slurp)/i';

        return (bool) preg_match($pattern, $ua);
    }
}
