<?php
/**
 * WPORG 2.0.8：统一输入入口，避免散落的超全局读取。
 *
 * 所有请求数据都从这里取：默认返回已清洗的字符串；
 * 需要原始值（正则检测）时用 raw* 方法，并说明只用于匹配、不落库。
 */

if (!defined('ABSPATH')) {
    exit;
}

class QIUFWA_Input
{
    public static function server(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $raw = isset($_SERVER[$key]) ? (string) $_SERVER[$key] : $default;

        return sanitize_text_field(wp_unslash($raw));
    }

    /** 原始值：只用于规则匹配，不写库、不输出。 */
    public static function rawServer(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- used for matching only.
        return isset($_SERVER[$key]) ? (string) $_SERVER[$key] : $default;
    }

    public static function get(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $raw = isset($_GET[$key]) ? (string) $_GET[$key] : $default;

        return sanitize_text_field(wp_unslash($raw));
    }

    public static function post(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $raw = isset($_POST[$key]) ? (string) $_POST[$key] : $default;

        return sanitize_text_field(wp_unslash($raw));
    }

    public static function cookie(string $key, string $default = ''): string
    {
        // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- sanitized on the next line.
        $raw = isset($_COOKIE[$key]) ? (string) $_COOKIE[$key] : $default;

        return sanitize_text_field(wp_unslash($raw));
    }
}
