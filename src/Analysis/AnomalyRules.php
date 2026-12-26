<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use RuntimeException;

/**
 * Fixed aggregate observations, not security verdicts or a scoring model.
 * No packet payloads, endpoint ranking, network activity or external baseline.
 */
final class AnomalyRules
{
    public static function evaluate(array $capture, AnomalyThresholds $config): array
    {
        $t = $config->values;
        $packets = $capture['packets'];
        $bytes = $capture['bytes'];
        $tcp = $capture['transport_stats']['TCP']['valid_headers'] ?? 0;
        $resets = $capture['tcp_flags']['RST'] ?? 0;
        $portObservations = array_sum($capture['ports']);
        $distinctPorts = count($capture['ports']);
        $timeline = $capture['analytics']['timeline'];
        $untimed = $timeline['untimed']['packets'];
        $timed = $packets-$untimed;
        $buckets = $timeline['buckets'];
        if ($packets<0 || $bytes<0 || $tcp<0 || $tcp>$packets || $resets<0 || $resets>$tcp
            || $portObservations<0 || $portObservations>$packets || $distinctPorts>$portObservations
            || $untimed<0 || $timed<0 || count($buckets)>120 || array_sum(array_column($buckets,'packets'))!==$timed
            || array_sum($capture['protocols'])!==$packets) {
            throw new RuntimeException('Anomaly aggregate totals do not reconcile.');
        }

        $peak = null;
        foreach ($buckets as $bucket) {
            if ($peak===null || $bucket['packets']>$peak['packets']
                || ($bucket['packets']===$peak['packets'] && $bucket['start_seconds']<$peak['start_seconds'])) {
                $peak=$bucket;
            }
        }
        $dominant = null;
        $dominantCount = 0;
        foreach ($capture['protocols'] as $name=>$count) {
            if ($dominant===null || $count>$dominantCount || ($count===$dominantCount && strcmp((string)$name,$dominant)<0)) {
                $dominant=(string)$name; $dominantCount=$count;
            }
        }
        $minimum=$t['minimum_packets'];
        $rules=[
            self::ratio('tcp-reset-share','TCP reset share',$resets,$tcp,$t['reset_percent'],$minimum,true,
                ['Eligible headers'=>'Structurally valid TCP headers','Excluded from denominator'=>$packets-$tcp],
                'Connection teardown, application restarts, unavailable services or capture placement can produce legitimate resets. Counts are packets, not connections.'),
            self::ratio('peak-time-bucket','Peak time-bucket concentration',$peak['packets']??0,$timed,$t['peak_percent'],$minimum,count($buckets)>=2,
                ['Peak UTC bucket start'=>$peak===null?'None':gmdate('Y-m-d H:i:s',$peak['start_seconds']).' UTC',
                    'Bucket width (seconds)'=>$timeline['width_seconds'],'Timeline buckets'=>count($buckets),'Untimed excluded'=>$untimed],
                'Batch transfers, scheduled backups, short capture windows and adaptive bucket width can concentrate traffic. This is a share of timed records, not an instantaneous rate. At least two buckets are required.'),
            self::ratio('protocol-concentration','Dominant protocol concentration',$dominantCount,$packets,$t['protocol_percent'],$minimum,true,
                ['Dominant capture category'=>$dominant??'None'],
                'A dedicated service, filtered capture or unsupported/malformed categories may dominate. This is a decoded packet category, not an application or threat attribution.'),
            self::countRule('destination-port-diversity','Observed destination-port diversity',$distinctPorts,$t['port_count'],$portObservations>=$minimum,
                'distinct numeric ports',['Eligible destination-port observations'=>$portObservations,'Minimum eligible packets'=>$minimum,'Unassigned packets'=>$packets-$portObservations],
                'Normal shared infrastructure, ephemeral client ports and varied services can increase diversity. TCP/UDP numeric destination ports are combined; no endpoint or scan inference is made.'),
            self::countRule('captured-volume','Captured byte volume',$bytes,$t['captured_bytes'],$packets>0,
                'captured bytes',['Capture records'=>$packets,'Recorded wire bytes'=>$capture['wire_bytes']],
                'Large file transfers, long captures and ordinary busy periods can exceed this threshold. Captured length is not unique application content or a throughput measurement.'),
        ];
        $counts=['threshold_met'=>0,'below_threshold'=>0,'insufficient_data'=>0];
        foreach ($rules as $rule) ++$counts[$rule['status']];
        return ['thresholds'=>$t,'counts'=>$counts,'rules'=>$rules];
    }

    private static function ratio(string $id,string $title,int $numerator,int $denominator,int $threshold,int $minimum,bool $eligible,array $extra,string $caution): array
    {
        // Compare exact integer counts (bounded by reader limits); rounding is display-only.
        $enough=$eligible && $denominator>=$minimum && $denominator>0;
        $status=self::status($enough,$numerator*100 >= $denominator*$threshold);
        $evidence=['Numerator'=>$numerator,'Denominator'=>$denominator,'Minimum eligible packets'=>$minimum]+$extra;
        return ['id'=>$id,'title'=>$title,'status'=>$status,
            'observed'=>$denominator>0?number_format($numerator*100/$denominator,2,'.','').' %':'Not available',
            'threshold'=>$threshold.' %','evidence'=>$evidence,'caution'=>$caution];
    }

    private static function countRule(string $id,string $title,int $count,int $threshold,bool $eligible,string $unit,array $evidence,string $caution): array
    {
        return ['id'=>$id,'title'=>$title,'status'=>self::status($eligible,$count>=$threshold),
            'observed'=>number_format($count).' '.$unit,'threshold'=>number_format($threshold).' '.$unit,
            'evidence'=>['Observed count'=>$count]+$evidence,'caution'=>$caution];
    }

    private static function status(bool $eligible,bool $met): string
    {
        return !$eligible?'insufficient_data':($met?'threshold_met':'below_threshold');
    }
}
