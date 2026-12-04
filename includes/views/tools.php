<?php
/**
 * 工具与自检页：日志保留 / 导出 CSV / 拦截页文案 / 系统自检
 *
 * 可用变量：$settings $checks $flash
 */

if (!defined('ABSPATH')) {
    exit;
}
?>
<div class="wrap qf-waf">
    <h1 class="qf-waf__title">
        <?php echo esc_html__('工具与自检', 'qiufeng-waf'); ?>
        <span class="qf-waf__ver">v<?php echo esc_html(QIUFWA_WAF_VERSION); ?></span>
    </h1>

    <?php if (!empty($flash)) : ?>
        <div class="qf-waf__flash"><?php echo esc_html($flash); ?></div>
    <?php endif; ?>

    <div class="qf-waf__panel">
        <h2><?php echo esc_html__('日志管理', 'qiufeng-waf'); ?></h2>
        <p class="qf-waf__desc">
            <?php echo esc_html__('拦截日志默认保留 90 天，每天清理一次。改小保留天数后点「立即清理」立刻生效。', 'qiufeng-waf'); ?>
        </p>

        <form method="post" action="<?php echo esc_url(admin_url('admin-post.php')); ?>" class="qf-waf__form">
            <input type="hidden" name="action" value="qiufwa_tools_save">
            <?php wp_nonce_field('qiufwa_tools'); ?>

            <table class="form-table">
                <tr>
                    <th><label for="qf-keep"><?php echo esc_html__('日志保留天数', 'qiufeng-waf'); ?></label></th>
                    <td>
                        <input type="number" id="qf-keep" name="log_keep_days" min="1" max="3650"
                               value="<?php echo esc_attr((int) ($settings['log_keep_days'] ?? 90)); ?>" class="small-text">
                        <p class="description">1 - 3650 天</p>
                    </td>
                </tr>
                <tr>
                    <th><label for="qf-bt"><?php echo esc_html__('拦截页标题', 'qiufeng-waf'); ?></label></th>
                    <td>
                        <input type="text" id="qf-bt" name="block_title" class="regular-text"
                               value="<?php echo esc_attr((string) ($settings['block_title'] ?? '')); ?>"
                               placeholder="请求被安全策略拦截">
                        <p class="description">留空使用默认文案</p>
                    </td>
                </tr>
                <tr>
                    <th><label for="qf-bm"><?php echo esc_html__('拦截页说明', 'qiufeng-waf'); ?></label></th>
                    <td>
                        <textarea id="qf-bm" name="block_message" rows="3" class="large-text"
                                  placeholder="如果你是本站的正常访问者，请稍后再试或联系站长。"><?php echo esc_textarea((string) ($settings['block_message'] ?? '')); ?></textarea>
                        <p class="description">可用占位符：<code>{ip}</code> <code>{rule}</code></p>
                    </td>
                </tr>
            </table>

            <?php submit_button(__('保存设置', 'qiufeng-waf')); ?>
        </form>

        <p>
            <a class="button" href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=qiufwa_export'), 'qiufwa_export')); ?>">
                <?php echo esc_html__('导出日志 CSV', 'qiufeng-waf'); ?>
            </a>

            <a class="button"
               href="<?php echo esc_url(wp_nonce_url(admin_url('admin-post.php?action=qiufwa_cleanup'), 'qiufwa_cleanup')); ?>"
               onclick="return confirm('确定按保留天数清理日志？');">
                <?php echo esc_html__('立即清理', 'qiufeng-waf'); ?>
            </a>
        </p>
        <p class="description">导出包含最近 50000 条记录，字段：时间、IP、方法、规则、动作、URI、UA</p>
    </div>

    <div class="qf-waf__panel">
        <h2><?php echo esc_html__('系统自检', 'qiufeng-waf'); ?></h2>
        <table class="widefat striped qf-waf__checks">
            <thead>
            <tr>
                <th style="width:180px">检查项</th>
                <th style="width:90px">结果</th>
                <th>说明</th>
            </tr>
            </thead>
            <tbody>
            <?php foreach ($checks as $c) : ?>
                <tr>
                    <td><?php echo esc_html($c['name']); ?></td>
                    <td>
                        <span class="qf-waf__ok <?php echo $c['ok'] ? 'is-ok' : 'is-bad'; ?>">
                            <?php echo $c['ok'] ? '正常' : '异常'; ?>
                        </span>
                    </td>
                    <td><?php echo esc_html($c['note']); ?></td>
                </tr>
            <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
