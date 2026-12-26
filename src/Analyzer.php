<?php
declare(strict_types=1);
namespace PcapLookup;
use RuntimeException;
use PcapLookup\Decode\LinkDecoder;
use PcapLookup\Decode\NetworkDecoder;
use PcapLookup\Analysis\ConversationAggregator;
use PcapLookup\Analysis\TrafficAnalytics;
use PcapLookup\Analysis\InspectorQuery;
use PcapLookup\Analysis\PacketInspector;
use PcapLookup\Analysis\AnomalyThresholds;
use PcapLookup\Analysis\AnomalyRules;
use PcapLookup\Analysis\ProcessingOptions;
use PcapLookup\Analysis\ProcessingBudget;
use PcapLookup\Analysis\SqliteAggregateStore;

require_once __DIR__ . '/Capture/PcapReader.php';
require_once __DIR__ . '/Capture/PcapngReader.php';
require_once __DIR__ . '/Decode/LinkDecoder.php';
require_once __DIR__ . '/Decode/TransportDecoder.php';
require_once __DIR__ . '/Decode/NetworkDecoder.php';
require_once __DIR__ . '/Analysis/ConversationAggregator.php';
require_once __DIR__ . '/Analysis/TrafficAnalytics.php';
require_once __DIR__ . '/Analysis/InspectorQuery.php';
require_once __DIR__ . '/Analysis/PacketInspector.php';
require_once __DIR__ . '/Analysis/AnomalyThresholds.php';
require_once __DIR__ . '/Analysis/AnomalyRules.php';
require_once __DIR__ . '/Analysis/ProcessingOptions.php';
require_once __DIR__ . '/Analysis/ProcessingBudget.php';

/** Basic IPv4/IPv6, TCP/UDP, ICMP, and ARP traffic statistics. */
final class Analyzer {
    public function analyze(string $file, ?InspectorQuery $query = null, ?AnomalyThresholds $thresholds = null, ?ProcessingOptions $options = null, ?callable $progress = null, ?callable $cancel = null): array {
        $out=['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'protocols'=>[],'sources'=>[],'destinations'=>[],'conversations'=>[],'ports'=>[],'start'=>null,'end'=>null,'start_ns'=>null,'end_ns'=>null,'warnings'=>[],'decode_statuses'=>[],'fragmented_packets'=>0,'vlan_packets'=>0,'transport_statuses'=>[],'transport_stats'=>[],'tcp_flags'=>[],'icmp_types'=>[],'application_basis'=>[],'application_observed'=>[],'application_hints'=>[],'application_kinds'=>[]];
        if (str_contains($file, '://') || !is_file($file)) throw new RuntimeException('Local file required.');
        $options??=ProcessingOptions::fromInput();
        $size=filesize($file);
        if ($size===false || $size>$options->limits['file_bytes']) throw new RuntimeException('Configured capture byte limit exceeded.');
        $budget=new ProcessingBudget($options,$progress,$cancel);
        $budget->notify(false);
        $magic = @file_get_contents($file, false, null, 0, 4);
        $reader = $magic === "\x0a\x0d\x0d\x0a" ? new PcapngReader() : new PcapReader();
        $conversations = new ConversationAggregator($options->limits['groups'],$options->backend==='sqlite'?new SqliteAggregateStore():null);
        try {
            $analytics = new TrafficAnalytics($options->limits['groups']);
            $inspector = $query === null ? null : new PacketInspector($query);
            $meta=$reader->read($file, function(array $p) use (&$out,$conversations,$analytics,$inspector,$options,$budget): void {
                $budget->observe($p['captured']);
                $out['packets']++; $out['bytes']+=$p['captured'];$out['wire_bytes']+=$p['wire'];
                if ($p['timestamp_ns'] !== null && ($out['start_ns'] === null || $p['timestamp_ns'] < $out['start_ns'])) {
                    $out['start_ns'] = $p['timestamp_ns'];
                    $out['start'] = $p['time'];
                }
                if ($p['timestamp_ns'] !== null && ($out['end_ns'] === null || $p['timestamp_ns'] > $out['end_ns'])) {
                    $out['end_ns'] = $p['timestamp_ns'];
                    $out['end'] = $p['time'];
                }
                $d=self::decode($p['raw'],$p['link']);$proto=$d['protocol'];
                $out['protocols'][$proto]=($out['protocols'][$proto]??0)+1;
                $status=$d['decode_status'];
                $inspector?->observe($p,$d);
                $out['decode_statuses'][$status]=($out['decode_statuses'][$status]??0)+1;
                if ($d['fragmented']??false) ++$out['fragmented_packets'];
                if (!empty($d['vlan_tags'])) ++$out['vlan_packets'];
                self::transportStats($out, $d, $options->limits['groups']);
                self::applicationStats($out, $d);
                $analytics->observe($d,$p['captured'],$p['wire'],$p['timestamp_ns']);
                $conversations->observe($d,$p['captured'],$p['wire'],$p['timestamp_ns']);
                if (!isset($d['src'],$d['dst']) || $status === 'malformed') return;
                if (isset($d['dport'])) {$port=(string)$d['dport'];if (!isset($out['ports'][$port]) && count($out['ports']) >= $options->limits['groups']) throw new RuntimeException('Port group limit exceeded.');$out['ports'][$port]=($out['ports'][$port]??0)+1;}
            },[$budget,'checkpoint']);
            $budget->checkpoint();
            $out=array_replace($out,$conversations->summary());
            $out['unassigned_ip_totals']=['packets'=>$out['packets']-$out['conversation_totals']['packets'],'bytes'=>$out['bytes']-$out['conversation_totals']['bytes'],'wire_bytes'=>$out['wire_bytes']-$out['conversation_totals']['wire_bytes']];
            $out['analytics']=$analytics->summary($out);
            $out['anomalies']=AnomalyRules::evaluate($out,$thresholds??AnomalyThresholds::fromInput());
            if ($inspector !== null) $out['inspector']=$inspector->summary();
            $out['metadata']=$meta;
            $links = $meta['link_types'] ?? [$meta['link_type']];
            if (array_diff($links, LinkDecoder::SUPPORTED)) $out['warnings'][]='Some link types cannot yet be decoded; totals include their frames.';
            if (($meta['untimed_packets'] ?? 0) > 0) $out['warnings'][]='Simple Packet Blocks have no timestamp and are excluded from time bounds.';
            if (($meta['subnanosecond_packets'] ?? 0) > 0) $out['warnings'][]='Subnanosecond timestamps are rounded down to whole nanoseconds.';
            if (($meta['skipped_blocks'] ?? 0) > 0) $out['warnings'][]='Some non-supported PCAPNG block types were skipped.';
            foreach (['protocols','sources','destinations','ports','decode_statuses','transport_statuses','tcp_flags','icmp_types','application_basis','application_observed','application_hints','application_kinds'] as $k) arsort($out[$k]);
            $budget->notify(true);
            $out['processing']=$budget->summary();
            return $out;
        } finally { $conversations->close(); }
    }
    /** Mutually exclusive packet classifications; fixed keys, no payload retention. */
    private static function applicationStats(array &$out, array $d): void {
        $basis = $d['application_basis'] ?? 'not_applicable';
        $out['application_basis'][$basis] = ($out['application_basis'][$basis] ?? 0) + 1;
        if ($basis === 'observed_signature') {
            $name = $d['application_protocol'];
            $kind = $name . ' ' . $d['application_kind'];
            $out['application_observed'][$name] = ($out['application_observed'][$name] ?? 0) + 1;
            $out['application_kinds'][$kind] = ($out['application_kinds'][$kind] ?? 0) + 1;
        } elseif ($basis === 'port_hint') {
            $name = $d['application_protocol'];
            $out['application_hints'][$name] = ($out['application_hints'][$name] ?? 0) + 1;
        }
    }
    /** Aggregate observed header data only; no payload storage or session inference. */
    private static function transportStats(array &$out, array $d, int $groupLimit): void {
        $status=$d['transport_status']??'not_applicable';
        $out['transport_statuses'][$status]=($out['transport_statuses'][$status]??0)+1;
        if (!isset($d['transport_protocol'])) return;
        $protocol=$d['transport_protocol'];
        if (!isset($out['transport_stats'][$protocol])) {
            $out['transport_stats'][$protocol]=[
                'observed'=>0,'valid_headers'=>0,'declared_bytes'=>0,'captured_bytes'=>0,
                'declared_body_bytes'=>0,'captured_body_bytes'=>0,
            ];
        }
        $s=&$out['transport_stats'][$protocol];
        ++$s['observed'];
        if (!($d['transport_header_valid']??false)) return;
        ++$s['valid_headers'];
        $s['declared_bytes']+=$d['transport_declared_length'];
        $s['captured_bytes']+=$d['transport_captured_length'];
        $s['declared_body_bytes']+=$d['transport_declared_body_bytes'];
        $s['captured_body_bytes']+=$d['transport_captured_body_bytes'];
        if ($protocol==='TCP') {
            foreach ($d['tcp_flags'] ?: ['None'] as $flag) $out['tcp_flags'][$flag]=($out['tcp_flags'][$flag]??0)+1;
        }
        if (isset($d['icmp_type'],$d['icmp_code'])) {
            $key=$protocol.' '.$d['icmp_type'].'/'.$d['icmp_code'];
            if (!isset($out['icmp_types'][$key]) && count($out['icmp_types'])>=$groupLimit) throw new RuntimeException('ICMP type/code group limit exceeded.');
            $out['icmp_types'][$key]=($out['icmp_types'][$key]??0)+1;
        }
    }
    public static function decode(string $b,int $link): array {
        return NetworkDecoder::decode($b, LinkDecoder::decode($b, $link));
    }
}
