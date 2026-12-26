<?php
declare(strict_types=1);

namespace PcapLookup\View;

/** Print-friendly HTML of the same aggregate projection as JSON/CSV. */
final class ReportView
{
    public static function render(array $report): void
    {
        ?>
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>PCAP Lookup | Capture report</title>
        <link rel="stylesheet" href="assets/report.css">
        <script src="assets/report.js" defer></script>
        </head><body><main>
        <nav class="report-nav"><a href="./">Back to analysis</a><button id="print-report" type="button" hidden>Print / Save PDF</button></nav>
        <header><p class="credit"><?= self::e($report['credit']) ?></p>
        <h1>Capture traffic report</h1><p>Offline aggregate metadata · Schema <?= self::e($report['schema_version']) ?></p></header>
        <section><h2>Capture identification</h2>
            <dl class="facts">
                <dt>SHA-256</dt><dd class="hash"><?= self::e($report['capture']['sha256']) ?></dd>
                <dt>File bytes</dt><dd><?= number_format($report['capture']['file_bytes']) ?></dd>
                <dt>Format</dt><dd><?= self::e($report['capture']['format']) ?></dd>
                <dt>Link types</dt><dd><?= self::e(implode(', ',$report['capture']['link_types'])) ?></dd>
                <dt>First timestamp (ns)</dt><dd><?= self::e($report['capture']['first_timestamp_ns']??'Untimed') ?></dd>
                <dt>Last timestamp (ns)</dt><dd><?= self::e($report['capture']['last_timestamp_ns']??'Untimed') ?></dd>
                <dt>Sections / interfaces</dt><dd><?= self::e((string)($report['capture']['sections']??'N/A').' / '.(string)($report['capture']['interfaces']??'N/A')) ?></dd>
            </dl>
        </section>
        <section><h2>Capture totals</h2>
            <p>Processing backend: <?= self::e($report['processing']['backend']) ?> · <?= number_format($report['processing']['packets_processed']) ?> records processed</p>
            <?php self::volumeTable([['label'=>'All records']+$report['totals'],['label'=>'Grouped IP records']+$report['ip_summary']['grouped'],['label'=>'Unassigned IP records']+$report['ip_summary']['unassigned']]); ?>
            <p><?= number_format($report['ip_summary']['endpoint_count']) ?> IP endpoints · <?= number_format($report['ip_summary']['ip_pair_count']) ?> IP pairs · <?= number_format($report['ip_summary']['conversation_group_count']) ?> conversation groups</p>
            <p><?= number_format($report['header_counts']['vlan_packets']) ?> VLAN-tagged packets · <?= number_format($report['header_counts']['fragmented_packets']) ?> fragmented packets</p>
        </section>
        <section><h2>Traffic distributions</h2>
            <p>Top ten groups, plus Other and unassigned rows when needed. Each distribution independently reconciles to capture totals.</p>
            <?php foreach (['protocols'=>'Protocol distribution','destination_ports'=>'Destination port distribution','senders'=>'Top IP senders','receivers'=>'Top IP receivers'] as $key=>$title): ?>
                <h3><?= self::e($title) ?></h3><?php self::volumeTable($report['distributions'][$key]); ?>
            <?php endforeach; ?>
        </section>
        <section><h2>Traffic timeline</h2><p>UTC bucket starts · <?= number_format($report['timeline']['width_seconds']) ?> seconds per bucket</p>
            <?php $rows=[]; foreach ($report['timeline']['buckets'] as $row) $rows[]=['label'=>gmdate('Y-m-d H:i:s',$row['start_seconds']).' UTC']+$row;
            $rows[]=['label'=>'Untimed records']+$report['timeline']['untimed'];
            self::volumeTable($rows); ?>
        </section>
        <section><h2>Decoder and application evidence</h2>
            <?php foreach (['protocols'=>'All decoded protocol categories','decode_statuses'=>'Network decode status','transport_statuses'=>'Transport decode status','application_basis'=>'Application evidence basis','application_observed'=>'Observed application signatures','application_hints'=>'Unverified port hints','application_kinds'=>'Application signature types'] as $key=>$label): ?>
                <h3><?= self::e($label) ?></h3>
                <table><thead><tr><th scope="col">Category</th><th scope="col">Packets</th></tr></thead><tbody>
                <?php foreach ($report['categories'][$key] as $row): ?><tr><td><?= self::e($row['label']) ?></td><td><?= number_format($row['packets']) ?></td></tr><?php endforeach; ?>
                <?php if (!$report['categories'][$key]): ?><tr><td colspan="2">No recorded observations.</td></tr><?php endif; ?>
                </tbody></table>
            <?php endforeach; ?>
        </section>
        <section><h2>Explainable traffic indicators</h2>
            <p><?= $report['anomalies']['counts']['threshold_met'] ?> threshold(s) met · <?= $report['anomalies']['counts']['below_threshold'] ?> below · <?= $report['anomalies']['counts']['insufficient_data'] ?> insufficient data</p>
            <?php foreach ($report['anomalies']['rules'] as $rule): ?>
                <article><h3><?= self::e($rule['title']) ?></h3>
                    <p><?= self::e(str_replace('_',' ',$rule['status'])) ?> · Observed: <?= self::e($rule['observed']) ?> · Threshold: <?= self::e($rule['threshold']) ?></p>
                    <dl class="facts"><?php foreach ($rule['evidence'] as $key=>$value): ?><dt><?= self::e($key) ?></dt><dd><?= self::e(is_int($value)?number_format($value):(string)$value) ?></dd><?php endforeach; ?></dl>
                    <p><?= self::e($rule['caution']) ?></p>
                </article>
            <?php endforeach; ?>
        </section>
        <section><h2>Warnings and limitations</h2>
            <ul><?php foreach (array_merge($report['warnings'],$report['limitations']) as $warning): ?><li><?= self::e($warning) ?></li><?php endforeach; ?></ul>
        </section>
        <footer><?= self::e($report['credit']) ?></footer>
        </main></body></html>
        <?php
    }

    private static function volumeTable(array $rows): void
    {
        ?><table><thead><tr><th scope="col">Group</th><th scope="col">Packets</th><th scope="col">Captured bytes</th><th scope="col">Wire bytes</th></tr></thead><tbody>
        <?php foreach ($rows as $row): ?><tr><th scope="row"><?= self::e($row['label']) ?></th><td><?= number_format($row['packets']) ?></td><td><?= number_format($row['bytes']) ?></td><td><?= number_format($row['wire_bytes']) ?></td></tr><?php endforeach; ?>
        <?php if (!$rows): ?><tr><td colspan="4">No recorded observations.</td></tr><?php endif; ?></tbody></table><?php
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    }
}
