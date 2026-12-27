'use strict';

// Only presentation changes. All exact numbers are rendered server-side.
(() => {
    const selector = document.getElementById('analytics-metric');
    const control = document.getElementById('analytics-metric-control');
    if (!selector || !control) return;
    const charts = document.querySelectorAll('[data-traffic-chart]');
    function update() {
        const metric = selector.value;
        if (!['packets', 'bytes', 'wire-bytes'].includes(metric)) return;
        for (const chart of charts) {
            const meters = [...chart.querySelectorAll('meter')];
            const values = meters.map(meter => Number(meter.getAttribute('data-' + metric)));
            if (!values.every(value => Number.isSafeInteger(value) && value >= 0)) continue;
            const max = values.reduce((largest, value) => Math.max(largest, value), 1);
            meters.forEach((meter, index) => {
                meter.max = max;
                meter.value = values[index];
            });
        }
    }
    selector.addEventListener('change', update);
    update();
    control.hidden = false;
})();
