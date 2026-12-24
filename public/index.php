<?php
declare(strict_types=1);

use PcapLookup\Http\UploadController;

require dirname(__DIR__) . '/src/Analyzer.php';
require dirname(__DIR__) . '/src/Http/UploadController.php';

ini_set('display_errors', '0');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');
session_name('PCAPLOOKUP');
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();
if (!is_string($_SESSION['csrf'] ?? null)) {
    $_SESSION['csrf'] = bin2hex(random_bytes(32));
}
$csrf = $_SESSION['csrf'];
session_write_close();

header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

// The PHP development server may fall back to index.php on unknown paths.
// Reject these routes consistently rather than returning the dashboard.
$requestPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if (!in_array($requestPath, ['/', '/index.php'], true)) {
    http_response_code(404);
    header('Content-Type: text/plain; charset=utf-8');
    echo 'Not found.';
    exit;
}

$result = (new UploadController())->handle($_SERVER, $_POST, $_FILES, $csrf);
http_response_code($result['status']);
if ($result['status'] === 405) {
    header('Allow: GET, POST');
}
$error = $result['error'];
$data = $result['data'];

function escape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}
function formatTimestamp(?int $ns): string
{
    if ($ns === null) return 'None';
    $seconds = intdiv($ns, 1000000000);
    $fraction = $ns % 1000000000;
    if ($fraction < 0) { --$seconds; $fraction += 1000000000; }
    return gmdate('Y-m-d H:i:s', $seconds) . sprintf('.%09d UTC', $fraction);
}
function renderRows(array $rows): void
{
    if (!$rows) {
        echo '<tr><td colspan="2">No decoded records.</td></tr>';
        return;
    }
    foreach (array_slice($rows, 0, 100, true) as $key => $value) {
        echo '<tr><td>' . escape((string) $key) . '</td><td>' . number_format((int) $value) . '</td></tr>';
    }
}
?>
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>PCAP Lookup | Web Security Insights</title>
    <link rel="stylesheet" href="assets/app.css">
    <script src="assets/theme.js" defer></script>
</head>
<body>
<main>
    <header class="top">
        <a class="brand" href="./">PCAP Lookup</a>
        <button type="button" class="secondary" id="theme-toggle" aria-label="Switch color theme" hidden>Switch theme</button>
    </header>
    <section class="intro">
        <p class="credit">Maloy Roy Orko · Web Security Insights</p>
        <h1>Traffic overview</h1>
        <p>Understand communicating IP addresses, protocols and traffic volume from an imported capture.</p>
    </section>
    <section class="panel upload">
        <h2>Analyze a capture</h2>
        <p>PCAP / PCAPNG · 16 MiB maximum · No persistent capture storage</p>
        <form action="./" method="post" enctype="multipart/form-data">
            <input type="hidden" name="csrf" value="<?= escape($csrf) ?>">
            <label for="capture">Choose capture file</label>
            <div class="form-row">
                <input required id="capture" name="capture" type="file" accept=".pcap,.cap,.pcapng">
                <button type="submit">Analyze capture</button>
            </div>
        </form>
        <?php if ($error !== ''): ?>
            <p class="notice error" role="alert"><?= escape($error) ?></p>
        <?php endif; ?>
    </section>
    <?php if ($data !== null): ?>
        <div class="result-heading"><h2>Capture summary</h2><a href="./">Clear results</a></div>
        <section class="stats" aria-label="Capture summary">
            <div><small>Packets</small><strong><?= number_format($data['packets']) ?></strong></div>
            <div><small>Captured bytes</small><strong><?= number_format($data['bytes']) ?></strong></div>
            <div><small>Recorded wire bytes</small><strong><?= number_format($data['wire_bytes']) ?></strong></div>
            <div><small>Source IP addresses</small><strong><?= number_format(count($data['sources'])) ?></strong></div>
        </section>
        <p class="meta">Format: <?= escape($data['metadata']['format'] ?? 'PCAP') ?> · Link types: <?= escape(implode(', ', $data['metadata']['link_types'] ?? [$data['metadata']['link_type']])) ?> · First timestamp: <?= escape(formatTimestamp($data['start_ns'])) ?></p>
        <?php if (isset($data['metadata']['interfaces'])): ?>
            <section class="panel"><h2>Capture interfaces</h2>
                <p class="meta"><?= (int) $data['metadata']['sections'] ?> section(s) · <?= count($data['metadata']['interfaces']) ?> interface(s)</p>
                <div class="scroll"><table><thead><tr><th>Section</th><th>Interface</th><th>Link type</th><th>Tick duration</th><th>Offset (s)</th></tr></thead><tbody>
                <?php foreach ($data['metadata']['interfaces'] as $interface): ?>
                    <tr><td><?= (int) $interface['section'] ?></td><td><?= (int) $interface['interface_id'] ?></td><td><?= (int) $interface['link_type'] ?></td><td><?= (int) $interface['ts_base'] ?>^-<?= (int) $interface['ts_exponent'] ?> s</td><td><?= (int) $interface['ts_offset_seconds'] ?></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
            </section>
        <?php endif; ?>
        <?php foreach ($data['warnings'] as $warning): ?>
            <p class="notice"><?= escape($warning) ?></p>
        <?php endforeach; ?>
        <p class="meta">VLAN-tagged packets: <?= number_format($data['vlan_packets']) ?> · Fragmented packets: <?= number_format($data['fragmented_packets']) ?> (no reassembly or port attribution)</p>
        <div class="grid">
            <?php foreach (['protocols' => 'Protocol categories', 'decode_statuses' => 'Header decoding status (link/network)', 'transport_statuses' => 'Transport decoding status', 'tcp_flags' => 'Observed TCP flags', 'icmp_types' => 'ICMP type/code counts', 'sources' => 'Source IP addresses', 'destinations' => 'Destination IP addresses', 'ports' => 'Destination ports'] as $key => $title): ?>
                <section class="panel">
                    <h2><?= escape($title) ?></h2>
                    <p class="meta">Showing up to 100 groups, ranked by packet count.</p>
                    <div class="scroll"><table><thead><tr><th scope="col">Name</th><th scope="col">Packets</th></tr></thead>
                        <tbody><?php renderRows($data[$key]); ?></tbody></table></div>
                </section>
            <?php endforeach; ?>
        </div>
        <section class="panel">
            <h2>Observed transport statistics</h2>
            <p>Only complete, structurally valid transport headers contribute byte counts. Body bytes are lengths after parsed headers, not extracted content. Flag counts overlap.</p>
            <div class="scroll"><table><thead><tr><th>Protocol</th><th>Header attempts</th><th>Valid headers</th><th>Declared bytes</th><th>Captured bytes</th><th>Declared body bytes</th><th>Captured body bytes</th></tr></thead><tbody>
                <?php if (!$data['transport_stats']): ?><tr><td colspan="7">No transport headers attempted.</td></tr><?php endif; ?>
                <?php foreach ($data['transport_stats'] as $protocol=>$stats): ?>
                    <tr><td><?= escape($protocol) ?></td><?php foreach (['observed','valid_headers','declared_bytes','captured_bytes','declared_body_bytes','captured_body_bytes'] as $field): ?><td><?= number_format($stats[$field]) ?></td><?php endforeach; ?></tr>
                <?php endforeach; ?>
            </tbody></table></div>
        </section>
        <section class="panel">
            <h2>IP conversations</h2>
            <p>Bidirectional endpoint groups, not individual sessions. Showing up to 200 groups. Directional statistics are planned for M06.</p>
            <div class="scroll"><table><thead><tr><th scope="col">Endpoints and protocol</th><th scope="col">Packets</th><th scope="col">Captured bytes</th></tr></thead>
                <tbody>
                <?php if (!$data['conversations']): ?><tr><td colspan="3">No decoded conversations.</td></tr><?php endif; ?>
                <?php foreach (array_slice($data['conversations'], 0, 200, true) as $key => $value): ?>
                    <tr><td><?= escape($key) ?></td><td><?= number_format($value['packets']) ?></td><td><?= number_format($value['bytes']) ?></td></tr>
                <?php endforeach; ?>
                </tbody></table></div>
        </section>
    <?php else: ?>
        <section class="panel empty"><h2>No capture analyzed</h2><p>Choose a PCAP or PCAPNG file to view its packet counts, IP addresses, destination ports and conversations.</p></section>
    <?php endif; ?>
    <footer>Credit to: <strong>Maloy Roy Orko – Web Security Insights</strong><span>Alpha · Passive header analysis · PCAP / PCAPNG</span></footer>
</main>
</body>
</html>
