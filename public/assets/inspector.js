'use strict';

// Prepare a filter locally. Never submit a file automatically or retain it in storage.
(() => {
    const filters = document.getElementById('inspector-filters');
    const capture = document.getElementById('capture');
    const page = document.getElementById('inspect_page');
    if (!filters || !capture || !page) return;
    const fields = ['ip_a','port_a','ip_b','port_b','protocol','scope'];
    const focus = () => { filters.open = true; capture.focus(); };
    for (const button of document.querySelectorAll('[data-inspect-preset]')) {
        button.addEventListener('click', () => {
            for (const field of fields) {
                const input = document.getElementById('inspect_' + field);
                if (input) input.value = button.getAttribute('data-' + field.replace('_','-')) || (field === 'scope' ? 'any' : '');
            }
            page.value = '1';
            focus();
        });
        button.hidden = false;
    }
    for (const button of document.querySelectorAll('[data-inspect-page]')) {
        button.addEventListener('click', () => {
            const value = Number(button.getAttribute('data-inspect-page'));
            if (Number.isInteger(value) && value >= 1 && value <= 4000) {
                page.value = String(value);
                focus();
            }
        });
        button.hidden = false;
    }
})();
