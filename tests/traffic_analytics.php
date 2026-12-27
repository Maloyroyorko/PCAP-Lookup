<?php
declare(strict_types=1);

require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\ConversationAggregator;
use PcapLookup\Analysis\TrafficAnalytics;

$checks = 0;
function m8check(bool $ok, string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M08 assertion failed: '.$label);
    ++$checks;
}
function m8decode(string $src='192.0.2.1', string $dst='198.51.100.1', string $proto='TCP', int $port=443): array {
    return ['src'=>$src,'dst'=>$dst,'protocol'=>$proto,'decode_status'=>'ok','transport_header_valid'=>true,'sport'=>40000,'dport'=>$port];
}
function m8aggregate(array $events): array {
    $analytics = new TrafficAnalytics();
    $conversations = new ConversationAggregator();
    $total = ['packets'=>0,'bytes'=>0,'wire_bytes'=>0];
    foreach ($events as [$d,$c,$w,$ns]) {
        $analytics->observe($d,$c,$w,$ns);
        $conversations->observe($d,$c,$w,$ns);
        ++$total['packets']; $total['bytes']+=$c; $total['wire_bytes']+=$w;
    }
    $capture = $total + $conversations->summary();
    foreach ($total as $field=>$count) $capture['unassigned_ip_totals'][$field] = $count-$capture['conversation_totals'][$field];
    return [$analytics->summary($capture),$total];
}
function m8reconcile(array $a, array $total): void {
    foreach (['protocols','destination_ports','senders','receivers'] as $key) {
        foreach ($total as $field=>$count) m8check(array_sum(array_column($a[$key],$field))===$count,$key.' '.$field);
        m8check(count($a[$key])<=TrafficAnalytics::TOP_LIMIT+2,$key.' chart cap');
    }
    foreach ($total as $field=>$count) m8check(array_sum(array_column($a['timeline']['buckets'],$field))+$a['timeline']['untimed'][$field]===$count,'timeline '.$field);
    m8check(count($a['timeline']['buckets'])<=TrafficAnalytics::MAX_BUCKETS,'timeline cap');
}
function m8rows(array $rows): array { return array_column($rows,null,'label'); }

[$a,$total] = m8aggregate([
    [m8decode(),40,60,2000000000],
    [m8decode('192.0.2.2','198.51.100.1','UDP',443),28,28,-1],
    [m8decode('192.0.2.1','192.0.2.1','TCP',0),40,40,0],
    [m8decode('2001:db8::1','2001:db8::2','UDP',53),48,70,null],
    [['protocol'=>'ARP','decode_status'=>'ok'],28,28,1000000000],
    [array_replace(m8decode(),['fragmented'=>true]),40,40,2000000000],
    [array_replace(m8decode(),['decode_status'=>'malformed']),40,40,2000000000],
]);
m8reconcile($a,$total);
m8check($a['timeline']['width_seconds']===1,'one-second initial width');
m8check(array_column($a['timeline']['buckets'],'start_seconds')===[-1,0,1,2],'negative floor and sorted time');
m8check(array_column($a['timeline']['buckets'],'packets')===[1,1,1,3],'bucket counts');
m8check($a['timeline']['untimed']===['packets'=>1,'bytes'=>48,'wire_bytes'=>70],'untimed volume');
$p=m8rows($a['destination_ports']);
m8check($p['TCP 443']['packets']===1 && $p['UDP 443']['packets']===1,'transport-specific ports');
m8check($p['TCP 0']['packets']===1,'port zero');
m8check($p['No validated destination port']['packets']===3,'no guessed port for malformed/fragment/non-IP');
$s=m8rows($a['senders']);
$r=m8rows($a['receivers']);
m8check($s['192.0.2.1']['packets']===3,'self counted once per sender direction');
m8check($r['192.0.2.1']['packets']===1,'self counted once per receiver direction');
m8check($s['Unassigned source IP']['packets']===2 && $r['Unassigned destination IP']['packets']===2,'IP unassigned');

[$a,$total]=m8aggregate([]);
m8reconcile($a,$total);
m8check($a['timeline']['buckets']===[] && $a['protocols']===[],'empty capture');
[$a,$total]=m8aggregate([[['protocol'=>'ARP','decode_status'=>'ok'],0,0,null]]);
m8reconcile($a,$total);
m8check($a['timeline']['buckets']===[] && $a['timeline']['untimed']['packets']===1,'untimed only');
[$a,$total]=m8aggregate([[m8decode(),40,40,0],[m8decode(),40,40,2000000000]]);
m8reconcile($a,$total);
m8check($a['timeline']['buckets'][1]['packets']===0,'zero gap filled');

$events=[];
for ($i=0;$i<250;++$i) $events[]=[m8decode('192.0.2.'.($i%20+1),'198.51.100.1','TCP',$i%20),40,60,$i*1000000000];
$events[]=[m8decode(),40,60,PHP_INT_MIN];
$events[]=[m8decode(),40,60,PHP_INT_MAX];
[$a,$total]=m8aggregate($events); m8reconcile($a,$total);
[$b,$reverseTotal]=m8aggregate(array_reverse($events)); m8reconcile($b,$reverseTotal);
m8check($a===$b,'order-independent rebucketing and ranking');
m8check($a['timeline']['width_seconds']>1,'adaptive coarsening');
m8check($a['timeline']['buckets'][0]['start_seconds']<=-9223372037,'minimum timestamp bucket');
m8check($a['timeline']['buckets'][count($a['timeline']['buckets'])-1]['start_seconds']<=9223372036,'maximum timestamp bucket');
m8check(isset(m8rows($a['senders'])['Other source IPs']),'top sender remainder');
m8check(isset(m8rows($a['destination_ports'])['Other destination ports']),'top port remainder');
for ($i=1;$i<count($a['timeline']['buckets']);++$i) {
    m8check($a['timeline']['buckets'][$i]['start_seconds']-$a['timeline']['buckets'][$i-1]['start_seconds']===$a['timeline']['width_seconds'],'contiguous coarsened buckets');
}

$bad = new TrafficAnalytics();
try { $bad->observe(m8decode(),40,39,0); m8check(false,'negative length exception'); }
catch (RuntimeException $e) { m8check($e->getMessage()==='Invalid traffic byte counts.','invalid length rejected'); }

$bad->observe(m8decode(),40,40,0);
try { $bad->summary(['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'endpoints'=>[],'unassigned_ip_totals'=>['packets'=>0,'bytes'=>0,'wire_bytes'=>0]]); m8check(false,'reconciliation exception'); }
catch (RuntimeException $e) { m8check($e->getMessage()==='Traffic analytics totals do not reconcile.','bad totals rejected'); }

// Exercise actual streaming reader and decoder, not only aggregator test doubles.
$frame=hex2bin('450000280000000040060000c0000201c6336402').pack('nnNNnnnn',12345,443,1,0,0x5010,8192,0,0);
$path=tempnam(sys_get_temp_dir(),'pcap-m08-');
if ($path===false) throw new RuntimeException('Fixture creation failed');
try {
    $header=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
    file_put_contents($path,$header.pack('VVVV',5,0,40,60).$frame.pack('VVVV',3,0,40,40).$frame);
    $capture=(new Analyzer())->analyze($path);
    m8reconcile($capture['analytics'],['packets'=>2,'bytes'=>80,'wire_bytes'=>100]);
    m8check(array_column($capture['analytics']['timeline']['buckets'],'packets')===[1,0,1],'reader time buckets');
    m8check($capture['analytics']['destination_ports'][0]['label']==='TCP 443','reader port');
    m8check($capture['analytics']['protocols'][0]['packets']===$capture['protocols']['TCP'],'reader protocol reconciliation');
} finally { unlink($path); }

echo "M08 traffic analytics regression: $checks assertions passed.\n";
