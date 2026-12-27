<?php
declare(strict_types=1);

use PcapLookup\Http\UploadController;
use PcapLookup\View\TrafficDashboard;
use PcapLookup\View\InspectorView;
use PcapLookup\View\AnomalyView;
use PcapLookup\View\ReportView;
use PcapLookup\View\ProcessingView;

require dirname(__DIR__) . '/src/Analyzer.php';
require dirname(__DIR__) . '/src/Http/UploadController.php';
require dirname(__DIR__) . '/src/View/TrafficDashboard.php';
require dirname(__DIR__) . '/src/View/InspectorView.php';
require dirname(__DIR__) . '/src/View/AnomalyView.php';
require dirname(__DIR__) . '/src/View/ReportView.php';
require dirname(__DIR__) . '/src/View/ProcessingView.php';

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
if ($result['status']===200 && isset($result['report_format'])) {
    $format=$result['report_format'];
    if ($format==='print') {
        header('Content-Type: text/html; charset=utf-8');
        ReportView::render($result['report']);
    } else {
        header('Content-Type: '.($format==='json'?'application/json':'text/csv').'; charset=utf-8');
        header('Content-Disposition: attachment; filename="pcap-lookup-report.'.$format.'"');
        echo $result['report_body'];
    }
    exit;
}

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
function renderDirection(array $row,string $prefix): string
{
    return number_format($row[$prefix.'_packets']).' / '.number_format($row[$prefix.'_bytes']).' / '.number_format($row[$prefix.'_wire_bytes']);
}
function renderConversationRows(array $rows): void
{
    if (!$rows) { echo '<tr><td colspan="7">No decoded groups.</td></tr>'; return; }
    foreach (array_slice($rows,0,200,true) as $row) {
        echo '<tr><td>'.escape($row['endpoint_a']).' ⇄ '.escape($row['endpoint_b']);
        if (isset($row['protocol'])) echo ' · '.escape($row['protocol']).' ('.escape($row['port_scope']).')';
        InspectorView::groupButton($row);
        echo '</td><td>'.escape(renderDirection($row,'a_to_b')).'</td><td>'.escape(renderDirection($row,'b_to_a')).'</td>';
        echo '<td>'.escape(renderDirection($row,'same_endpoint')).'</td>';
        echo '<td>'.escape(number_format($row['packets']).' / '.number_format($row['bytes']).' / '.number_format($row['wire_bytes'])).'</td>';
        echo '<td>'.escape(formatTimestamp($row['first_ns'])).' – '.escape(formatTimestamp($row['last_ns'])).'</td>';
        echo '<td>'.number_format($row['untimed_packets']).'</td></tr>';
    }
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
    <script src="assets/analytics.js" defer></script>
    <script src="assets/inspector.js" defer></script>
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
            <?php InspectorView::fields($data['inspector']['filters']??[]); ?>
            <?php AnomalyView::fields($data['anomalies']['thresholds']??[]); ?>
            <?php ProcessingView::fields($data['processing']??[]); ?>
            <label for="capture">Choose capture file</label>
            <div class="form-row">
                <input required id="capture" name="capture" type="file" accept=".pcap,.cap,.pcapng">
                <button type="submit" name="report_format" value="dashboard">Analyze capture</button>
            </div>
            <div class="report-actions">
                <button type="submit" class="secondary" name="report_format" value="json">Export JSON</button>
                <button type="submit" class="secondary" name="report_format" value="csv">Export CSV</button>
                <button type="submit" class="secondary" name="report_format" value="print">Print-ready report</button>
            </div>
            <p class="meta">Reports cover the entire capture and include the SHA-256 identifier. Re-select the capture to export after analysis; nothing is retained.</p>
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
            <div><small>Observed IP endpoints</small><strong><?= number_format(count($data['endpoints'])) ?></strong></div>
        </section>
        <p class="meta capture-hash">SHA-256: <code><?= escape($data['capture_identity']['sha256']) ?></code> · File bytes: <?= number_format($data['capture_identity']['file_bytes']) ?></p>
        <?php ProcessingView::summary($data['processing']); ?>
        <?php TrafficDashboard::render($data['analytics']); ?>
        <?php AnomalyView::render($data['anomalies']); ?>
        <?php InspectorView::render($data['inspector']); ?>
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
            <?php foreach (['protocols' => 'Protocol categories', 'application_basis' => 'Application evidence categories', 'application_observed' => 'Application signatures (packet-local)', 'application_kinds' => 'Observed signature types', 'application_hints' => 'Port-based service hints (unverified)', 'decode_statuses' => 'Header decoding status (link/network)', 'transport_statuses' => 'Transport decoding status', 'tcp_flags' => 'Observed TCP flags', 'icmp_types' => 'ICMP type/code counts', 'sources' => 'Source IP addresses', 'destinations' => 'Destination IP addresses', 'ports' => 'Destination ports'] as $key => $title): ?>
                <section class="panel">
                    <h2><?= escape($title) ?></h2>
                    <p class="meta">Showing up to 100 groups, ranked by packet count.</p>
                    <div class="scroll"><table><thead><tr><th scope="col">Name</th><th scope="col">Packets</th></tr></thead>
                        <tbody><?php renderRows($data[$key]); ?></tbody></table></div>
                </section>
            <?php endforeach; ?>
        </div>
        <section class="panel">
            <h2>Application classification limits</h2>
            <p>Observed signatures are packet-local structural matches, not proof of a service or session. Port hints are unverified. No reassembly, decryption, names, URLs or content extraction. Empty, truncated, oversized or unrecognized bodies may yield hints or remain unclassified.</p>
        </section>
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
            <h2>IP endpoint statistics</h2>
            <p><?= number_format(count($data['endpoints'])) ?> distinct IPs · <?= number_format(count($data['ip_pairs'])) ?> IP pairs · <?= number_format(count($data['conversations'])) ?> endpoint groups</p>
            <p class="meta">Packets / captured bytes / recorded wire bytes. Sent and received both include self-addressed packets; peer counts exclude self. Showing up to 200 endpoints.</p>
            <div class="scroll"><table><thead><tr><th>IP</th><th>Distinct peers</th><th>Sent</th><th>Received</th><th>Self packets</th><th>First / last timestamp</th></tr></thead><tbody>
                <?php if (!$data['endpoints']): ?><tr><td colspan="6">No decoded IP endpoints.</td></tr><?php endif; ?>
                <?php foreach (array_slice($data['endpoints'],0,200,true) as $host=>$row): ?>
                <tr><td><?= escape($host) ?> <?php InspectorView::hostButton($host); ?></td><td><?= number_format($row['peers']) ?></td><td><?= escape(renderDirection($row,'sent')) ?></td><td><?= escape(renderDirection($row,'received')) ?></td><td><?= number_format($row['self_packets']) ?></td><td><?= escape(formatTimestamp($row['first_ns'])) ?> – <?= escape(formatTimestamp($row['last_ns'])) ?></td></tr>
                <?php endforeach; ?>
            </tbody></table></div>
        </section>
        <section class="panel">
            <h2>IP conversations</h2>
            <p>Canonical observed groups, not individual sessions or client/server roles. A and B use numeric-address ordering; identical endpoints use the self column. Values are packets / captured bytes / recorded wire bytes.</p>
            <p class="meta">Grouped packets: <?= number_format($data['conversation_totals']['packets']) ?> · Unassigned packets: <?= number_format($data['unassigned_ip_totals']['packets']) ?> (<?= number_format($data['unassigned_ip_totals']['bytes']) ?> captured bytes / <?= number_format($data['unassigned_ip_totals']['wire_bytes']) ?> recorded wire bytes)</p>
            <?php foreach (['ip_pairs'=>'IP pairs (all protocols)','conversations'=>'Endpoint groups (by protocol and observed ports)'] as $key=>$title): ?>
                <h3><?= escape($title) ?></h3>
                <p class="meta">Showing up to 200 groups; untimed records do not affect time bounds. IP-only groups do not imply port attribution.</p>
                <div class="scroll"><table><thead><tr><th>A ⇄ B</th><th>A to B</th><th>B to A</th><th>Self</th><th>Total</th><th>First / last timestamp</th><th>Untimed packets</th></tr></thead><tbody>
                <?php renderConversationRows($data[$key]); ?>
                </tbody></table></div>
            <?php endforeach; ?>
        </section>
    <?php else: ?>
        <section class="panel empty"><h2>No capture analyzed</h2><p>Choose a PCAP or PCAPNG file to view its packet counts, IP addresses, destination ports and conversations.</p></section>
    <?php endif; ?>
    <footer>Credit to: <strong>Maloy Roy Orko – Web Security Insights</strong><span>Alpha · Passive header analysis · PCAP / PCAPNG</span></footer>
</main>
</body>
</html>
