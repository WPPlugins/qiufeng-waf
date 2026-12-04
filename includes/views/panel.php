<?php
/**
 * 面板视图：日志 / 统计 / 授权卡片
 *
 * 可用变量：$license $settings $stats $logs $pages $page $rule $labels $flash $tab
 */

if (!defined('ABSPATH')) {
    exit;
}

$card = '';
$currentUrl = admin_url('admin.php?page=' . QIUFWA_Admin::SLUG);
?>

<div class="wrap qf-waf">
    <h1 class="qf-waf__title">
        秋风WAF
        <span class="qf-waf__ver">v<?php echo esc_html(QIUFWA_WAF_VERSION); ?></span>
        <span class="qf-waf__badge <?php echo ($settings['mode'] === 'block') ? 'is-block' : 'is-observe'; ?>">
            <?php echo ($settings['mode'] === 'block') ? '拦截模式' : '观察模式'; ?>
        </span>
    </h1>

    <?php if ($flash) : ?>
        <div class="qf-waf__flash"><?php echo esc_html($flash); ?></div>
    <?php endif; ?>

    <!-- 授权卡片 -->
    <div class="qf-waf__panel qf-waf__license is-ok">
    <h2>秋风WAF 免费版</h2>
    <p class="qf-waf__desc">
        本插件完全免费，所有拦截规则与日志功能默认开启，不需要任何授权。
        设置页可以切换观察/拦截模式、调整 CC 阈值、配置 IP 黑白名单。
        秋风博客:qfblog.cn
    </p>
</div>

    <!-- 模式切换 -->
    <div class="qf-waf__panel">
        <form method="post" class="qf-waf__form">
            <?php wp_nonce_field('qiufwa_action'); ?>
            <input type="hidden" name="qf_action" value="mode">
            <strong>运行模式：</strong>
            <label><input type="radio" name="mode" value="observe" <?php checked($settings['mode'], 'observe'); ?>> 观察（只记录）</label>
            <label><input type="radio" name="mode" value="block" <?php checked($settings['mode'], 'block'); ?>> 拦截（直接拒绝）</label>
            <button type="submit" class="button button-primary">保存模式</button>
            <a class="button" href="<?php echo esc_url(admin_url('admin.php?page=' . QIUFWA_Admin::SLUG . '-settings')); ?>">更多设置</a>
        </form>
    </div>

    <!-- 统计 -->
    <div class="qf-waf__stats">
        <div class="qf-waf__stat"><b><?php echo (int) $stats['today']; ?></b><span>今日命中</span></div>
        <div class="qf-waf__stat"><b><?php echo (int) $stats['total']; ?></b><span>累计命中</span></div>
        <div class="qf-waf__stat"><b><?php echo (int) $logs['total']; ?></b><span>当前筛选结果</span></div>
        <div class="qf-waf__stat"><b><?php echo (int) $stats['ips_today']; ?></b><span>今日独立 IP</span></div>
    </div>

    <div class="qf-waf__grid">
        <div class="qf-waf__panel">
            <h2>今日规则分布</h2>
            <div class="qf-waf__scroll">
            <table class="qf-waf__table">
                <thead><tr><th>规则</th><th>次数</th></tr></thead>
                <tbody>
                <?php if (empty($stats['by_rule'])) : ?>
                    <tr><td colspan="2" class="qf-waf__empty">今天还没有命中</td></tr>
                <?php else : ?>
                    <?php foreach ($stats['by_rule'] as $r) : ?>
                        <tr>
                            <td><?php echo esc_html($labels[$r['rule']] ?? $r['rule']); ?></td>
                            <td><?php echo (int) $r['num']; ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
            </div>
        </div>

        <div class="qf-waf__panel">
            <h2>今日来源 IP Top 10</h2>
            <div class="qf-waf__scroll">
            <table class="qf-waf__table">
                <thead><tr><th>IP</th><th>次数</th><th>操作</th></tr></thead>
                <tbody>
                <?php if (empty($stats['by_ip'])) : ?>
                    <tr><td colspan="3" class="qf-waf__empty">暂无数据</td></tr>
                <?php else : ?>
                    <?php foreach ($stats['by_ip'] as $r) : ?>
                        <tr>
                            <td><code><?php echo esc_html($r['ip']); ?></code></td>
                            <td><?php echo (int) $r['num']; ?></td>
                            <td>
                                <form method="post" style="margin:0">
                                    <?php wp_nonce_field('qiufwa_action'); ?>
                                    <input type="hidden" name="qf_action" value="ban">
                                    <input type="hidden" name="ip" value="<?php echo esc_attr($r['ip']); ?>">
                                    <button type="submit" class="button button-small">封禁 1 天</button>
                                    <button type="submit" class="button button-small" name="qf_action" value="unban">解封</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
                </tbody>
            </table>
            </div>
        </div>
    </div>

    <!-- 日志 -->
    <div class="qf-waf__panel">
        <div class="qf-waf__bar">
            <form method="get" class="qf-waf__form">
                <input type="hidden" name="page" value="<?php echo esc_attr(QIUFWA_Admin::SLUG); ?>">
                <select name="rule">
                    <option value="">全部规则</option>
                    <?php foreach ($labels as $key => $label) : ?>
                        <option value="<?php echo esc_attr($key); ?>" <?php selected($rule, $key); ?>>
                            <?php echo esc_html($label); ?>
                        </option>
                    <?php endforeach; ?>
                </select>
                <button type="submit" class="button">筛选</button>
            </form>
            <form method="post" class="qf-waf__form" style="margin:0">
                <?php wp_nonce_field('qiufwa_action'); ?>
                <input type="hidden" name="qf_action" value="clear">
                <button type="submit" class="button" onclick="return confirm('确定清空所有日志？')">清空日志</button>
            </form>
            <form method="post" class="qf-waf__form" style="margin:0">
                <?php wp_nonce_field('qiufwa_action'); ?>
                <input type="hidden" name="qf_action" value="export">
                <button type="submit" class="button">导出 CSV</button>
            </form>
            <span class="qf-waf__muted">共 <?php echo (int) $logs['total']; ?> 条 · 第 <?php echo (int) $page; ?> / <?php echo (int) $pages; ?> 页</span>
        </div>

        <?php if (empty($logs['list'])) : ?>
            <p class="qf-waf__empty">没有记录</p>
        <?php else : ?>
            <div class="qf-waf__scroll">
            <table class="qf-waf__table qf-waf__table--logs">
                <thead>
                <tr>
                    <th>时间</th><th>规则</th><th>模式</th><th>IP</th><th>方法</th><th>请求地址</th><th>操作</th>
                </tr>
                </thead>
                <tbody>
                <?php foreach ($logs['list'] as $row) : ?>
                    <tr>
                        <td data-label="时间"><?php echo esc_html(wp_date('m-d H:i:s', (int) $row['created'])); ?></td>
                        <td data-label="规则"><span class="qf-waf__tag <?php echo esc_attr($row['action'] === 'observe' ? 'is-observe' : ''); ?>">
                            <?php echo esc_html($labels[$row['rule']] ?? $row['rule']); ?></span>
                            <?php if (!empty($row['reason'])) : ?>
                                <span class="qf-waf__reason"><?php echo esc_html($row['reason']); ?></span>
                            <?php endif; ?></td>
                        <td data-label="模式"><?php echo esc_html($row['action'] === 'observe' ? '观察' : '拦截'); ?></td>
                        <td data-label="IP"><code><?php echo esc_html($row['ip']); ?></code></td>
                        <td data-label="方法"><?php echo esc_html($row['method']); ?></td>
                        <td data-label="地址" class="qf-waf__uri" title="<?php echo esc_attr($row['uri']); ?>"><?php echo esc_html($row['uri']); ?></td>
                        <td data-label="操作">
                            <form method="post" style="margin:0">
                                <?php wp_nonce_field('qiufwa_action'); ?>
                                <input type="hidden" name="qf_action" value="ban">
                                <input type="hidden" name="ip" value="<?php echo esc_attr($row['ip']); ?>">
                                <button type="submit" class="button button-small">封禁</button>
                                <button type="submit" class="button button-small" name="qf_action" value="unban">解封</button>
                            </form>
                        </td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
            </div>

            <?php if ($pages > 1) : ?>
                <div class="qf-waf__pager">
                    <?php
                    $base = add_query_arg([
                        'page' => QIUFWA_Admin::SLUG,
                        'rule' => $rule,
                    ], admin_url('admin.php'));
                    for ($i = 1; $i <= min($pages, 10); $i++) {
                        $url = add_query_arg('paged', $i, $base);
                        $cls = ((int) $i === (int) $page) ? 'is-on' : '';
                        echo '<a class="' . esc_attr($cls) . '" href="' . esc_url($url) . '">' . (int) $i . '</a>';
                    }
                    ?>
                </div>
            <?php endif; ?>
        <?php endif; ?>
    </div>
</div>

