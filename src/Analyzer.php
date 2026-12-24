<?php
declare(strict_types=1);
namespace PcapLookup;
use RuntimeException;

require_once __DIR__ . '/Capture/PcapReader.php';
require_once __DIR__ . '/Capture/PcapngReader.php';

/** Basic IPv4/IPv6, TCP/UDP, ICMP, and ARP traffic statistics. */
final class Analyzer {
    public function analyze(string $file): array {
        $out=['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'protocols'=>[],'sources'=>[],'destinations'=>[],'conversations'=>[],'ports'=>[],'start'=>null,'end'=>null,'start_ns'=>null,'end_ns'=>null,'warnings'=>[]];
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
            if (!isset($d['src'],$d['dst'])) return;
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
        if (array_diff($links, [1,101])) $out['warnings'][]='Some link types cannot yet be decoded; totals include their frames.';
        if (($meta['untimed_packets'] ?? 0) > 0) $out['warnings'][]='Simple Packet Blocks have no timestamp and are excluded from time bounds.';
        if (($meta['subnanosecond_packets'] ?? 0) > 0) $out['warnings'][]='Subnanosecond timestamps are rounded down to whole nanoseconds.';
        if (($meta['skipped_blocks'] ?? 0) > 0) $out['warnings'][]='Some non-supported PCAPNG block types were skipped.';
        foreach (['protocols','sources','destinations','ports'] as $k) arsort($out[$k]);
        uasort($out['conversations'],static fn($a,$b)=>$b['packets']<=>$a['packets']);
        return $out;
    }
    public static function decode(string $b,int $link): array {
        $n=strlen($b);$offset=0;
        if ($link===1) {
            if ($n<14) return ['protocol'=>'TRUNCATED'];
            $type=unpack('n',substr($b,12,2))[1];$offset=14;
            for($i=0;$i<2 && in_array($type,[0x8100,0x88a8],true);$i++){
                if($n<$offset+4)return ['protocol'=>'TRUNCATED'];
                $type=unpack('n',substr($b,$offset+2,2))[1];$offset+=4;
            }
            if($type===0x0806)return ['protocol'=>'ARP'];
        } elseif($link===101) {
            if(!$n)return ['protocol'=>'TRUNCATED'];
            $type=match(ord($b[0])>>4){4=>0x0800,6=>0x86dd,default=>0};
        } else return ['protocol'=>'UNSUPPORTED-LINK'];
        if($type===0x0800){
            if($n<$offset+20 || (ord($b[$offset])>>4)!==4)return ['protocol'=>'TRUNCATED'];
            $ihl=(ord($b[$offset])&15)*4;
            if($ihl<20||$n<$offset+$ihl)return ['protocol'=>'TRUNCATED'];
            $total=unpack('n',substr($b,$offset+2,2))[1];
            if($total<$ihl)return ['protocol'=>'MALFORMED'];
            $end=min($n,$offset+$total);
            $proto=ord($b[$offset+9]);$src=inet_ntop(substr($b,$offset+12,4));$dst=inet_ntop(substr($b,$offset+16,4));
            $fragment=unpack('n',substr($b,$offset+6,2))[1]&0x1fff;$offset+=$ihl;
        } elseif($type===0x86dd){
            if($n<$offset+40 || (ord($b[$offset])>>4)!==6)return ['protocol'=>'TRUNCATED'];
            $length=unpack('n',substr($b,$offset+4,2))[1];$proto=ord($b[$offset+6]);
            $src=inet_ntop(substr($b,$offset+8,16));$dst=inet_ntop(substr($b,$offset+24,16));
            $offset+=40;$end=min($n,$offset+$length);$fragment=0;
            if(in_array($proto,[0,43,44,50,51,60],true))return ['protocol'=>'IPv6-EXT','src'=>$src,'dst'=>$dst];
        } else return ['protocol'=>'OTHER-L2'];
        $name=match($proto){6=>'TCP',17=>'UDP',1=>'ICMP',58=>'ICMPv6',default=>'IP-'.$proto};
        $d=['protocol'=>$name,'src'=>$src,'dst'=>$dst];
        if(!$fragment && in_array($proto,[6,17],true) && $end>=$offset+4){
            $d['sport']=unpack('n',substr($b,$offset,2))[1];$d['dport']=unpack('n',substr($b,$offset+2,2))[1];
        }
        return $d;
    }
}
