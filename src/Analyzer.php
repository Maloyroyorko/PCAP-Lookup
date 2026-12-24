<?php
declare(strict_types=1);
namespace PcapLookup;
use RuntimeException;

/** Bounded reader of classic libpcap files; PCAPNG belongs to milestone M03. */
final class PcapReader {
    public function read(string $path, callable $visit): array {
        $fp = fopen($path, 'rb');
        if (!$fp) throw new RuntimeException('Cannot read capture.');
        try {
            $global = fread($fp, 24);
            if (strlen($global) !== 24) throw new RuntimeException('PCAP global header truncated.');
            [$endian,$nano] = match (bin2hex(substr($global,0,4))) {
                'd4c3b2a1'=>['V',false], 'a1b2c3d4'=>['N',false],
                '4d3cb2a1'=>['V',true], 'a1b23c4d'=>['N',true],
                default=>throw new RuntimeException('Unsupported capture signature; classic PCAP required.')
            };
            $u32 = static fn(string $s): int => unpack($endian,$s)[1];
            $u16 = static fn(string $s): int => unpack($endian === 'V' ? 'v' : 'n',$s)[1];
            if ($u16(substr($global,4,2)) !== 2 || $u16(substr($global,6,2)) !== 4) throw new RuntimeException('Unsupported PCAP version.');
            $snap = $u32(substr($global,16,4)); $link = $u32(substr($global,20,4)) & 65535;
            if ($snap < 1 || $snap > 16777216) throw new RuntimeException('Invalid snapshot length.');
            $count=0;
            while (true) {
                $h=fread($fp,16);
                if ($h === '') break;
                if (strlen($h)!==16) throw new RuntimeException('Truncated packet header.');
                $sec=$u32(substr($h,0,4)); $sub=$u32(substr($h,4,4));
                $cap=$u32(substr($h,8,4)); $wire=$u32(substr($h,12,4));
                $unit=$nano?1000000000:1000000;
                if ($sub >= $unit || $cap > $wire || $cap > $snap || $cap > 262144) throw new RuntimeException('Invalid packet metadata or length.');
                $data=$cap ? fread($fp,$cap) : '';
                if (strlen($data)!==$cap) throw new RuntimeException('Packet data truncated.');
                if (++$count > 200000) throw new RuntimeException('Packet limit reached.');
                $visit(['time'=>$sec+$sub/$unit,'captured'=>$cap,'wire'=>$wire,'link'=>$link,'raw'=>$data]);
            }
            return ['packets'=>$count,'link_type'=>$link,'resolution'=>$nano?'nanoseconds':'microseconds'];
        } finally { fclose($fp); }
    }
}

/** Basic IPv4/IPv6, TCP/UDP, ICMP, and ARP traffic statistics. */
final class Analyzer {
    public function analyze(string $file): array {
        $out=['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'protocols'=>[],'sources'=>[],'destinations'=>[],'conversations'=>[],'ports'=>[],'start'=>null,'end'=>null,'warnings'=>[]];
        $meta=(new PcapReader())->read($file, function(array $p) use (&$out): void {
            $out['packets']++; $out['bytes']+=$p['captured'];$out['wire_bytes']+=$p['wire'];
            $out['start']=$out['start']===null?$p['time']:min($out['start'],$p['time']);
            $out['end']=$out['end']===null?$p['time']:max($out['end'],$p['time']);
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
        if (!in_array($meta['link_type'],[1,101],true)) $out['warnings'][]='This link type cannot yet be decoded; totals include its frames.';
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
