<?php
declare(strict_types=1);

namespace PcapLookup\View;

use PcapLookup\Analysis\AnomalyThresholds;

final class AnomalyView
{
    public static function fields(array $values): void
    {
        ?>
        <details class="anomaly-settings">
            <summary>Anomaly indicator thresholds</summary>
            <p class="meta">Illustrative defaults, not a learned baseline. Adjust for the capture's expected workload. Thresholds apply to this upload only.</p>
            <div class="inspector-fields">
                <?php foreach (AnomalyThresholds::FIELDS as $key=>[$default,$low,$high,$label]): ?>
                    <label for="anomaly_<?= $key ?>"><?= self::e($label) ?>
                        <input id="anomaly_<?= $key ?>" name="anomaly_<?= $key ?>" type="number" min="<?= $low ?>" max="<?= $high ?>" step="1" required value="<?= (int)($values[$key]??$default) ?>">
                    </label>
                <?php endforeach; ?>
            </div>
        </details>
        <?php
    }

    public static function render(array $result): void
    {
        $labels=['threshold_met'=>'Threshold met','below_threshold'=>'Below threshold','insufficient_data'=>'Insufficient data'];
        ?>
        <section class="panel" aria-labelledby="anomaly-heading">
            <h2 id="anomaly-heading">Explainable traffic indicators</h2>
            <p>Threshold observations, not attack verdicts. Review evidence in context; below threshold does not mean safe.</p>
            <p class="meta"><?= $result['counts']['threshold_met'] ?> threshold(s) met · <?= $result['counts']['below_threshold'] ?> below threshold · <?= $result['counts']['insufficient_data'] ?> insufficient data</p>
            <div class="anomaly-grid">
                <?php foreach ($result['rules'] as $rule): ?>
                    <article class="anomaly-rule">
                        <div class="anomaly-title">
                            <h3><?= self::e($rule['title']) ?></h3>
                            <span class="anomaly-status" data-status="<?= self::e($rule['status']) ?>"><?= self::e($labels[$rule['status']]) ?></span>
                        </div>
                        <dl class="anomaly-measures">
                            <div><dt>Observed</dt><dd><?= self::e($rule['observed']) ?></dd></div>
                            <div><dt>Threshold (≥)</dt><dd><?= self::e($rule['threshold']) ?></dd></div>
                        </dl>
                        <details open>
                            <summary>Supporting evidence</summary>
                            <dl class="anomaly-evidence">
                                <?php foreach ($rule['evidence'] as $label=>$value): ?>
                                    <dt><?= self::e($label) ?></dt>
                                    <dd><?= self::e(is_int($value)?number_format($value):(string)$value) ?></dd>
                                <?php endforeach; ?>
                            </dl>
                        </details>
                        <p class="meta"><strong>Interpretation limits:</strong> <?= self::e($rule['caution']) ?></p>
                    </article>
                <?php endforeach; ?>
            </div>
        </section>
        <?php
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    }
}
