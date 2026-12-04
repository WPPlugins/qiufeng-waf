/**
 * 秋风WAF 后台脚本（rebind 表单展开/收起）
 */
(function () {
    var toggle = document.getElementById('qf-rebind-toggle');
    var form = document.getElementById('qf-rebind-form');
    if (!toggle || !form) {
        return;
    }

    toggle.addEventListener('click', function () {
        var show = form.style.display === 'none';
        form.style.display = show ? 'flex' : 'none';
        if (show) {
            var input = form.querySelector('input[name="domain"]');
            if (input) {
                input.focus();
                input.select();
            }
        }
    });
})();