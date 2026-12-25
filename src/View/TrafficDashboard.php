<?php
declare(strict_types=1);

namespace PcapLookup\View;

/** Server-rendered exact counts and native meters; JS only selects a visual metric. */
final class TrafficDashboard
{
    public static function render(array $analytics): void
    {
        $timeline = $analytics['timeline'];
        $rows = [];
        foreach ($timeline['buckets'] as $row) {
            $rows[] = ['label'=>gmdate('Y-m-d H:i:s', $row['start_seconds']).' UTC'] + $row;
        }
        ?>
        <section class="panel analytics" aria-labelledby="analytics-heading">
            <div class="analytics-heading">
                <h2 id="analytics-heading">Traffic analytics</h2>
                <div class="metric-control" id="analytics-metric-control" hidden>
                    <label for="analytics-metric">Bar metric</label>
                    <select id="analytics-metric">
                        <option value="packets">Packets</option>
                        <option value="bytes">Captured bytes</option>
                        <option value="wire-bytes">Recorded wire bytes</option>
                    </select>
                </div>
            </div>
            <p class="meta">Bars scale to the largest row within each chart. Rankings use packet count; byte metrics do not change membership. All numbers are capture-record totals.</p>
            <h3>Traffic timeline</h3>
            <p class="meta">UTC bucket starts · <?= number_format($timeline['width_seconds']) ?> second(s) per bucket · Includes zero-count intervals.</p>
            <?php self::chart($rows, 'Traffic timeline', 'UTC bucket start'); ?>
            <p class="meta" id="untimed-traffic">Untimed records: <?= number_format($timeline['untimed']['packets']) ?> packets / <?= number_format($timeline['untimed']['bytes']) ?> captured bytes / <?= number_format($timeline['untimed']['wire_bytes']) ?> recorded wire bytes (excluded from timeline bars).</p>
            <div class="analytics-grid">
                <section>
                    <h3>Protocol distribution</h3>
                    <?php self::chart($analytics['protocols'], 'Protocol distribution', 'Protocol'); ?>
                </section>
                <section>
                    <h3>Destination port distribution</h3>
                    <?php self::chart($analytics['destination_ports'], 'Destination port distribution', 'Transport / port'); ?>
                </section>
                <section>
                    <h3>Top IP senders</h3>
                    <?php self::chart($analytics['senders'], 'Top IP senders', 'Source IP'); ?>
                </section>
                <section>
                    <h3>Top IP receivers</h3>
                    <?php self::chart($analytics['receivers'], 'Top IP receivers', 'Destination IP'); ?>
                </section>
            </div>
            <p class="meta">Each distribution shows up to ten ranked groups, plus Other and unassigned rows when needed. Sender and receiver charts each reconcile separately with the capture; do not add them together.</p>
        </section>
        <?php
    }

    private static function chart(array $rows, string $title, string $label): void
    {
        if (!$rows) {
            echo '<p class="meta">No records for this chart.</p>';
            return;
        }
        $max = max(1, max(array_column($rows,'packets')));
        ?>
        <div class="analytics-scroll scroll" tabindex="0" role="region" aria-label="<?= self::escape($title) ?>">
            <table class="analytics-table" data-traffic-chart aria-label="<?= self::escape($title) ?>">
                <thead><tr><th scope="col"><?= self::escape($label) ?></th><th scope="col" class="bar-column">Relative volume</th><th scope="col">Packets</th><th scope="col">Captured bytes</th><th scope="col">Wire bytes</th></tr></thead>
                <tbody>
                <?php foreach ($rows as $row): ?>
                    <tr>
                        <th scope="row"><?= self::escape($row['label']) ?></th>
                        <td class="bar-column"><meter aria-hidden="true" min="0" max="<?= $max ?>" value="<?= $row['packets'] ?>" data-packets="<?= $row['packets'] ?>" data-bytes="<?= $row['bytes'] ?>" data-wire-bytes="<?= $row['wire_bytes'] ?>"></meter></td>
                        <td><?= number_format($row['packets']) ?></td><td><?= number_format($row['bytes']) ?></td><td><?= number_format($row['wire_bytes']) ?></td>
                    </tr>
                <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    private static function escape(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8');
    }
}
