<?php
declare(strict_types=1);
namespace PcapLookup;
use RuntimeException;
use PcapLookup\Decode\LinkDecoder;
use PcapLookup\Decode\NetworkDecoder;

require_once __DIR__ . '/Capture/PcapReader.php';
require_once __DIR__ . '/Capture/PcapngReader.php';
require_once __DIR__ . '/Decode/LinkDecoder.php';
require_once __DIR__ . '/Decode/NetworkDecoder.php';

/** Basic IPv4/IPv6, TCP/UDP, ICMP, and ARP traffic statistics. */
final class Analyzer {
    public function analyze(string $file): array {
        $out=['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'protocols'=>[],'sources'=>[],'destinations'=>[],'conversations'=>[],'ports'=>[],'start'=>null,'end'=>null,'start_ns'=>null,'end_ns'=>null,'warnings'=>[],'decode_statuses'=>[],'fragmented_packets'=>0,'vlan_packets'=>0];
        if (str_contains($file, '://') || !is_file($file)) throw new RuntimeException('Local file required.');
        $magic = @file_get_contents($file, false, null, 0, 4);
        $reader = $magic === "\x0a\x0d\x0d\x0a" ? new PcapngReader() : new PcapReader();
        $meta=$reader->read($file, function(array $p) use (&$out): void {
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
            $out['decode_statuses'][$status]=($out['decode_statuses'][$status]??0)+1;
            if ($d['fragmented']??false) ++$out['fragmented_packets'];
            if (!empty($d['vlan_tags'])) ++$out['vlan_packets'];
            if (!isset($d['src'],$d['dst']) || $status === 'malformed') return;
            foreach (['sources'=>$d['src'],'destinations'=>$d['dst']] as $bucket=>$ip) {
                if (!isset($out[$bucket][$ip]) && count($out[$bucket]) >= 10000) throw new RuntimeException('Endpoint group limit exceeded.');
                $out[$bucket][$ip]=($out[$bucket][$ip]??0)+1;
            }
            $left=$d['src'].(isset($d['sport'])?':'.$d['sport']:'');
            $right=$d['dst'].(isset($d['dport'])?':'.$d['dport']:'');
            $pair=[$left,$right];sort($pair,SORT_STRING);
            $key=implode(' | ',$pair).' | '.$proto;
            if (!isset($out['conversations'][$key]) && count($out['conversations']) >= 10000) throw new RuntimeException('Conversation group limit exceeded.');
            $out['conversations'][$key]['packets']=($out['conversations'][$key]['packets']??0)+1;
            $out['conversations'][$key]['bytes']=($out['conversations'][$key]['bytes']??0)+$p['captured'];
            if (isset($d['dport'])) {$port=(string)$d['dport'];if (!isset($out['ports'][$port]) && count($out['ports']) >= 10000) throw new RuntimeException('Port group limit exceeded.');$out['ports'][$port]=($out['ports'][$port]??0)+1;}
        });
        $out['metadata']=$meta;
        $links = $meta['link_types'] ?? [$meta['link_type']];
        if (array_diff($links, LinkDecoder::SUPPORTED)) $out['warnings'][]='Some link types cannot yet be decoded; totals include their frames.';
        if (($meta['untimed_packets'] ?? 0) > 0) $out['warnings'][]='Simple Packet Blocks have no timestamp and are excluded from time bounds.';
        if (($meta['subnanosecond_packets'] ?? 0) > 0) $out['warnings'][]='Subnanosecond timestamps are rounded down to whole nanoseconds.';
        if (($meta['skipped_blocks'] ?? 0) > 0) $out['warnings'][]='Some non-supported PCAPNG block types were skipped.';
        foreach (['protocols','sources','destinations','ports','decode_statuses'] as $k) arsort($out[$k]);
        uasort($out['conversations'],static fn($a,$b)=>$b['packets']<=>$a['packets']);
        return $out;
    }
    public static function decode(string $b,int $link): array {
        return NetworkDecoder::decode($b, LinkDecoder::decode($b, $link));
    }
}
