<?php
declare(strict_types=1);

namespace PcapLookup\Report;

use RuntimeException;

/** One bounded, aggregate-only projection shared by every export format. */
final class ReportBuilder
{
    private const FIELDS = ['packets','bytes','wire_bytes'];
    private const ZERO = ['packets'=>0,'bytes'=>0,'wire_bytes'=>0];
    private const WARNINGS = [
        'Some link types cannot yet be decoded; totals include their frames.',
        'Simple Packet Blocks have no timestamp and are excluded from time bounds.',
        'Subnanosecond timestamps are rounded down to whole nanoseconds.',
        'Some non-supported PCAPNG block types were skipped.',
    ];

    public static function build(array $data): array
    {
        $identity = $data['capture_identity'];
        if (!is_string($identity['sha256']) || preg_match('/\A[0-9a-f]{64}\z/D',$identity['sha256'])!==1
            || !is_int($identity['file_bytes']) || $identity['file_bytes']<24 || $identity['file_bytes']>16777216) {
            throw new RuntimeException('Invalid capture identity.');
        }
        $total=self::counts($data);
        $grouped=self::counts($data['conversation_totals']);
        $unassigned=self::counts($data['unassigned_ip_totals']);
        self::reconcile([$grouped,$unassigned],$total);
        $chart=$data['analytics'];
        $distributions=[];
        foreach (['protocols','destination_ports','senders','receivers'] as $key) {
            if (count($chart[$key])>12) throw new RuntimeException('Report group limit exceeded.');
            $rows=[];
            foreach ($chart[$key] as $row) $rows[]=['label'=>(string)$row['label']]+self::counts($row);
            self::reconcile($rows,$total);
            $distributions[$key]=$rows;
        }
        $timeline=$chart['timeline'];
        if (count($timeline['buckets'])>120 || !is_int($timeline['width_seconds']) || $timeline['width_seconds']<1) {
            throw new RuntimeException('Invalid timeline report bounds.');
        }
        $buckets=[];
        foreach ($timeline['buckets'] as $row) {
            $buckets[]=['start_seconds'=>$row['start_seconds']]+self::counts($row);
        }
        $untimed=self::counts($timeline['untimed']);
        self::reconcile(array_merge($buckets,[$untimed]),$total);
        $categories=[];
        foreach (['protocols','decode_statuses','transport_statuses','application_basis','application_observed','application_hints','application_kinds'] as $key) {
            $categories[$key]=self::countRows($data[$key]);
        }
        foreach (['protocols','decode_statuses','transport_statuses','application_basis'] as $key) {
            if (array_sum(array_column($categories[$key],'packets'))!==$total['packets']) throw new RuntimeException('Report category totals do not reconcile.');
        }
        $meta=$data['metadata'];
        $anomalies=self::anomalies($data['anomalies']);
        return [
            'schema_version'=>'1.0',
            'credit'=>'Maloy Roy Orko | Web Security Insights',
            'capture'=>[
                'sha256'=>$identity['sha256'],'file_bytes'=>$identity['file_bytes'],
                'format'=>$meta['format']??'PCAP',
                'link_types'=>array_values($meta['link_types']??[$meta['link_type']]),
                // Signed integer nanoseconds as decimal strings, avoiding JS/CSV precision loss.
                'first_timestamp_ns'=>$data['start_ns']===null?null:(string)$data['start_ns'],
                'last_timestamp_ns'=>$data['end_ns']===null?null:(string)$data['end_ns'],
                'sections'=>$meta['sections']??null,'interfaces'=>isset($meta['interfaces'])?count($meta['interfaces']):null,
            ],
            'totals'=>$total,
            'processing'=>[
                'backend'=>$data['processing']['backend'],
                'limits'=>array_intersect_key($data['processing']['limits'],array_flip(['file_bytes','packets','groups','seconds'])),
                'packets_processed'=>$data['processing']['packets_processed'],
                'captured_bytes_processed'=>$data['processing']['captured_bytes_processed'],
            ],
            'ip_summary'=>[
                'endpoint_count'=>count($data['endpoints']), 'ip_pair_count'=>count($data['ip_pairs']),
                'conversation_group_count'=>count($data['conversations']),
                'grouped'=>$grouped,'unassigned'=>$unassigned,
            ],
            'header_counts'=>['vlan_packets'=>$data['vlan_packets'],'fragmented_packets'=>$data['fragmented_packets']],
            'distributions'=>$distributions,
            'timeline'=>['width_seconds'=>$timeline['width_seconds'],'buckets'=>$buckets,'untimed'=>$untimed],
            'categories'=>$categories,
            'anomalies'=>$anomalies,
            'warnings'=>array_values(array_intersect(self::WARNINGS,$data['warnings'])),
            'limitations'=>[
                'Aggregate metadata only; no packet rows, payloads, names, URLs, credentials or uploaded filename.',
                'Distributions show up to ten ranked groups plus Other and unassigned rows. Each chart reconciles independently; do not add sender and receiver totals.',
                'Time buckets exclude untimed records; untimed counts are listed separately. Exact capture time bounds are signed decimal nanoseconds.',
                'Captured and recorded wire bytes are capture record lengths, not unique network or application bytes.',
                'Application signatures are packet-local; port hints are unverified. Threshold observations are not security verdicts.',
                'No network enrichment, decryption, fragment reassembly or session reconstruction. Capture placement, truncation and duplicate records can affect interpretation.',
                'The SHA-256 identifies the uploaded bytes, not authenticity or chain of custody.',
            ],
        ];
    }

    private static function counts(array $row): array
    {
        $result=[];
        foreach (self::FIELDS as $field) {
            if (!isset($row[$field]) || !is_int($row[$field]) || $row[$field]<0) throw new RuntimeException('Invalid report counts.');
            $result[$field]=$row[$field];
        }
        if ($result['wire_bytes']<$result['bytes']) throw new RuntimeException('Invalid report lengths.');
        return $result;
    }

    private static function reconcile(array $rows,array $total): void
    {
        $sum=self::ZERO;
        foreach ($rows as $row) foreach (self::FIELDS as $field) $sum[$field]+=$row[$field];
        if ($sum!==$total) throw new RuntimeException('Report totals do not reconcile.');
    }

    private static function countRows(array $map): array
    {
        if (count($map)>10000) throw new RuntimeException('Report category limit exceeded.');
        $rows=[];
        foreach ($map as $label=>$count) {
            if (!is_int($count) || $count<0) throw new RuntimeException('Invalid category count.');
            $rows[]=['label'=>(string)$label,'packets'=>$count];
        }
        return $rows;
    }

    private static function anomalies(array $source): array
    {
        // Explicit fields from the fixed rules. Do not serialize arbitrary analyzer fields.
        $allowed=[
            'tcp-reset-share'=>['Numerator','Denominator','Minimum eligible packets','Eligible headers','Excluded from denominator'],
            'peak-time-bucket'=>['Numerator','Denominator','Minimum eligible packets','Peak UTC bucket start','Bucket width (seconds)','Timeline buckets','Untimed excluded'],
            'protocol-concentration'=>['Numerator','Denominator','Minimum eligible packets','Dominant capture category'],
            'destination-port-diversity'=>['Observed count','Eligible destination-port observations','Minimum eligible packets','Unassigned packets'],
            'captured-volume'=>['Observed count','Capture records','Recorded wire bytes'],
        ];
        if (count($source['rules'])!==count($allowed)) throw new RuntimeException('Invalid report rule count.');
        $rules=[];
        $counts=['threshold_met'=>0,'below_threshold'=>0,'insufficient_data'=>0];
        foreach ($source['rules'] as $rule) {
            $id=$rule['id'];
            if (!isset($allowed[$id]) || !isset($counts[$rule['status']])) throw new RuntimeException('Invalid report rule.');
            $evidence=array_intersect_key($rule['evidence'],array_flip($allowed[$id]));
            if (count($evidence)!==count($allowed[$id])) throw new RuntimeException('Incomplete report rule evidence.');
            $rules[]=['id'=>$id,'title'=>$rule['title'],'status'=>$rule['status'],'observed'=>$rule['observed'],
                'threshold'=>$rule['threshold'],'evidence'=>$evidence,'caution'=>$rule['caution']];
            ++$counts[$rule['status']];
            unset($allowed[$id]);
        }
        if ($counts!==$source['counts']) throw new RuntimeException('Report rule totals do not reconcile.');
        return ['thresholds'=>array_intersect_key($source['thresholds'],array_flip(['minimum_packets','reset_percent','peak_percent','protocol_percent','port_count','captured_bytes'])),
            'counts'=>$counts,'rules'=>$rules];
    }
}
