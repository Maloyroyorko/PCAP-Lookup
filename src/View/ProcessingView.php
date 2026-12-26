<?php
declare(strict_types=1);
namespace PcapLookup\View;

use PcapLookup\Analysis\ProcessingOptions;

final class ProcessingView
{
    public static function fields(array $result=[]): void
    {
        $available=ProcessingOptions::sqliteAvailable();
        ?>
        <details class="anomaly-settings">
            <summary>Processing limits and storage</summary>
            <p class="meta">Set stricter request-local caps. The upload remains limited to 16 MiB, 200,000 records and 10,000 groups per map. SQLite is optional and holds only private temporary aggregate metadata.</p>
            <div class="inspector-fields">
                <label for="processing_backend">Aggregate storage
                    <select id="processing_backend" name="processing_backend">
                        <option value="memory" <?= ($result['backend']??'memory')==='memory'?'selected':'' ?>>Memory (default)</option>
                        <option value="sqlite" <?= !$available?'disabled':(($result['backend']??'')==='sqlite'?'selected':'') ?>>SQLite <?= $available?'':'(extension unavailable)' ?></option>
                    </select>
                </label>
                <?php foreach (ProcessingOptions::FIELDS as $key=>[$default,$min,$max,$label]): ?>
                    <label for="processing_<?= $key ?>"><?= htmlspecialchars($label,ENT_QUOTES,'UTF-8') ?>
                        <input id="processing_<?= $key ?>" name="processing_<?= $key ?>" type="number" min="<?= $min ?>" max="<?= $max ?>" step="1" required value="<?= (int)($result['limits'][$key]??$default) ?>">
                    </label>
                <?php endforeach; ?>
            </div>
            <p class="meta">Web analysis is synchronous. The deadline is cooperative; the PHP host's own runtime limits can stop it earlier. No background jobs or retained capture.</p>
        </details>
        <?php
    }

    public static function summary(array $result): void
    {
        ?>
        <p class="meta">Processing complete · <?= htmlspecialchars($result['backend'],ENT_QUOTES,'UTF-8') ?> aggregate storage · <?= number_format($result['packets_processed']) ?> records · <?= number_format($result['captured_bytes_processed']) ?> captured bytes</p>
        <?php
    }
}
