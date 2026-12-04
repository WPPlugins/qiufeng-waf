<?php
/**
 * 设置页视图
 *
 * 可用变量：$settings $labels $license $flash
 */

if (!defined('ABSPATH')) {
    exit;
}
?>

<div class="wrap qf-waf">
    <h1 class="qf-waf__title">
        秋风WAF 设置
        <span class="qf-waf__badge <?php echo ($settings['mode'] === 'block') ? 'is-block' : 'is-observe'; ?>">
            <?php echo ($settings['mode'] === 'block') ? '拦截模式' : '观察模式'; ?>
        </span>
    </h1>

    <?php if ($flash) : ?>
        <div class="qf-waf__flash"><?php echo esc_html($flash); ?></div>
    <?php endif; ?>

    <form method="post" action="options.php">
        <?php settings_fields('qiufwa_group'); ?>

        <div class="qf-waf__panel">
            <h2>基础</h2>
            <table class="form-table">
                <tr>
                    <th>启用防火墙</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[enabled]" value="1"
                                <?php checked(!empty($settings['enabled'])); ?>> 开启（关闭后不再拦截）
                        </label>
                    </td>
                </tr>
                <tr>
                    <th>放行搜索引擎蜘蛛</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr($opt); ?>[spider_allow]" value="1" <?php checked(!empty($settings['spider_allow'])); ?>>
                            放行谷歌、百度、必应、360、搜狗、神马等搜索引擎的抓取（推荐开启）
                        </label>
                        <p class="description">开启后这些蜘蛛不受规则和 CC 限制，避免影响收录。
                        仅按 UA 判断，伪造 UA 的爬虫仍受规则库约束。</p>
                    </td>
                </tr>

                <tr>
                    <th>运行模式</th>
                    <td>
                        <label><input type="radio" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[mode]" value="observe"
                                <?php checked($settings['mode'], 'observe'); ?>> 观察模式（只记录，不拦截）</label><br>
                        <label><input type="radio" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[mode]" value="block"
                                <?php checked($settings['mode'], 'block'); ?>> 拦截模式（命中规则直接拒绝）</label>
                        <p class="description">建议先用观察模式跑一两天，确认日志里没有误杀本站正常接口，再切到拦截模式。</p>
                    </td>
                </tr>
                <tr>
                    <th>启用的规则</th>
                    <td>
                        <fieldset>
                            <?php foreach ($labels as $key => $label) : ?>
                                <?php if (in_array($key, ['rate', 'cc'], true)) { continue; } ?>
                                <label style="display:inline-block;margin:0 14px 8px 0">
                                    <input type="checkbox"
                                           name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[rules][]"
                                           value="<?php echo esc_attr($key); ?>"
                                        <?php checked(in_array($key, (array) $settings['rules'], true)); ?>>
                                    <?php echo esc_html($label); ?>
                                </label>
                            <?php endforeach; ?>
                        </fieldset>
                    </td>
                </tr>
            </table>
        </div>

        <div class="qf-waf__panel">
            <h2>白名单 / 黑名单</h2>
            <table class="form-table">
                <tr>
                    <th>URL 白名单（一行一条，正则）</th>
                    <td>
                        <textarea name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[whitelist_urls]" rows="5" class="large-text code"><?php
                            echo esc_textarea($settings['whitelist_urls']); ?></textarea>
                        <p class="description">
                            命中的请求完全跳过防火墙。默认已放行后台、登录、wp-cron、REST API 与 wp-content；
                            如果你确认 REST 不走正常业务，可以删掉 <code>^/wp-json/</code> 以加强防护。
                        </p>
                    </td>
                </tr>
                <tr>
                    <th>IP 白名单</th>
                    <td>
                        <textarea name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[ip_whitelist]" rows="3" class="large-text code"><?php
                            echo esc_textarea($settings['ip_whitelist']); ?></textarea>
                        <p class="description">一行一个，支持 CIDR（如 10.0.0.0/8）。白名单内的 IP 不会被拦截。</p>
                    </td>
                </tr>
                <tr>
                    <th>IP 黑名单</th>
                    <td>
                        <textarea name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[ip_blacklist]" rows="3" class="large-text code"><?php
                            echo esc_textarea($settings['ip_blacklist']); ?></textarea>
                    </td>
                </tr>
                <tr>
                    <th>UA 黑名单</th>
                    <td>
                        <textarea name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[ua_blacklist]" rows="3" class="large-text code"><?php
                            echo esc_textarea($settings['ua_blacklist']); ?></textarea>
                        <p class="description">一行一个关键字，命中即拦截（内置扫描器库已覆盖常见工具）。</p>
                    </td>
                </tr>
                <tr>
                    <th>敏感词</th>
                    <td>
                        <textarea name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[sensitive_words]" rows="3" class="large-text code"><?php
                            echo esc_textarea($settings['sensitive_words']); ?></textarea>
                        <p class="description">POST/PUT 正文里出现这些词会被拦截，可用于拦垃圾评论与广告。</p>
                    </td>
                </tr>
            </table>
        </div>

        <div class="qf-waf__panel">
            <h2>CC 防护</h2>
            <table class="form-table">
                <tr>
                    <th>启用</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_enabled]" value="1"
                                <?php checked(!empty($settings['cc_enabled'])); ?>> 开启 CC 防护
                        </label>
                    </td>
                </tr>
                <tr>
                    <th>规则</th>
                    <td>
                        <input type="number" min="10" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_window]"
                               value="<?php echo (int) $settings['cc_window']; ?>" class="small-text"> 秒内超过
                        <input type="number" min="10" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_limit]"
                               value="<?php echo (int) $settings['cc_limit']; ?>" class="small-text"> 次请求，封禁
                        <input type="number" min="60" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_ban]"
                               value="<?php echo (int) $settings['cc_ban']; ?>" class="small-text"> 秒
                    </td>
                </tr>
                <tr>
                    <th>智能防护</th>
                    <td>
                        <label style="display:block;margin-bottom:6px">
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_smart]" value="1" <?php checked(!empty($settings['cc_smart'])); ?>>
                            静态资源不计入 CC（favicon、图片、CSS、JS、wp-content 等）
                        </label>
                        <label style="display:block;margin-bottom:6px">
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_skip_static]" value="1" <?php checked(!empty($settings['cc_skip_static'])); ?>>
                            跳过站点图标、robots.txt 等固定文件
                        </label>
                        <label style="display:block">
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[cc_challenge]" value="1" <?php checked(!empty($settings['cc_challenge'])); ?>>
                            超限时先给 JS 挑战页（真人浏览器自动通过，脚本工具被挡）
                        </label>
                        <p class="description">
                            开启 JS 挑战后，频率超限的访客会先看到「正在验证浏览器」的过渡页，正常浏览器 1 秒内自动通过；不执行 JS 的采集脚本会一直卡住，最终被拒绝。
                        </p>
                    </td>
                </tr>

                <tr>
                    <th>IP 获取方式</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[trust_proxy]" value="1"
                                <?php checked(!empty($settings['trust_proxy'])); ?>>
                            站点在 CDN / 反向代理后面（取 X-Forwarded-For）
                        </label>
                        <p class="description">只有使用 Cloudflare 或 Nginx 反代时才需要开启，否则请保持关闭，避免伪造头绕过。</p>
                    </td>
                </tr>
            </table>
        </div>

        <div class="qf-waf__panel">
            <h2>日志与告警</h2>
            <table class="form-table">
                <tr>
                    <th>记录日志</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[log_enabled]" value="1"
                                <?php checked(!empty($settings['log_enabled'])); ?>> 开启
                        </label>
                    </td>
                </tr>
                <tr>
                    <th>邮件告警</th>
                    <td>
                        <label>
                            <input type="checkbox" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[alert_enabled]" value="1"
                                <?php checked(!empty($settings['alert_enabled'])); ?>> 拦截时发邮件
                        </label>
                        <p>
                            <input type="email" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[alert_to]"
                                   value="<?php echo esc_attr($settings['alert_to']); ?>" class="regular-text"
                                   placeholder="收件邮箱">
                            最频繁
                            <input type="number" min="1" name="<?php echo esc_attr(QIUFWA_DB::OPTION); ?>[alert_interval]"
                                   value="<?php echo (int) $settings['alert_interval']; ?>" class="small-text"> 分钟一封
                        </p>
                        <p class="description">发信使用 WordPress 自带邮件功能（wp_mail），需要站点能正常发信。</p>
                    </td>
                </tr>
            </table>
        </div>





<?php submit_button('保存设置'); ?>
    </form>

    <form method="post" id="qf-rules-sync-form" style="display:none">
        <?php wp_nonce_field('qiufwa_action'); ?>
        <input type="hidden" name="qf_action" value="sync_rules">
    </form>
</div>
