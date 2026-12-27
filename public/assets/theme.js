'use strict';
const root = document.documentElement;
const button = document.getElementById('theme-toggle');
const preference = window.matchMedia('(prefers-color-scheme: dark)');
function currentTheme() {
    return root.dataset.theme || (preference.matches ? 'dark' : 'light');
}
function updateLabel() {
    button.textContent = currentTheme() === 'dark' ? 'Light mode' : 'Dark mode';
}
try {
    const saved = localStorage.getItem('pcap-theme');
    if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;
} catch (_) { /* theme still works without browser storage */ }
button.hidden = false;
updateLabel();
button.addEventListener('click', () => {
    root.dataset.theme = currentTheme() === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('pcap-theme', root.dataset.theme); } catch (_) {}
    updateLabel();
});
preference.addEventListener('change', updateLabel);
