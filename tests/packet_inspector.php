<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\InspectorQuery;
use PcapLookup\Analysis\PacketInspector;

$checks = 0;
function i9check(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M09 assertion failed: '.$label);
    ++$checks;
}
function i9query(array $fields=[]): InspectorQuery {
    $input=[];
    foreach ($fields as $key=>$value) $input['inspect_'.$key]=$value;
    return InspectorQuery::fromInput($input);
}
function i9decoded(array $extra=[]): array {
    return array_replace(['protocol'=>'TCP','decode_status'=>'ok','src'=>'192.0.2.1','dst'=>'198.51.100.1','sport'=>0,'dport'=>443,'transport_header_valid'=>true,'transport_status'=>'ok','tcp_flags'=>['ACK']],$extra);
}
function i9packet(int $number): array {
    return ['number'=>$number,'offset'=>24+56*($number-1),'timestamp_ns'=>$number,'captured'=>40,'wire'=>60,'link'=>101,'raw'=>'synthetic-private-marker'];
}
function i9filter(InspectorQuery $query,array $d): bool {
    return $query->matches($d['protocol'],InspectorQuery::endpoints($d));
}
$d=i9decoded();
foreach ([
    [[],true], [['ip_a'=>'192.0.2.1'],true], [['ip_a'=>'198.51.100.1'],true],
    [['ip_a'=>'203.0.113.1'],false], [['ip_a'=>'192.0.2.1','ip_b'=>'198.51.100.1'],true],
    [['ip_a'=>'198.51.100.1','ip_b'=>'192.0.2.1'],true],
    [['ip_a'=>'198.51.100.1','port_a'=>'443','ip_b'=>'192.0.2.1','port_b'=>'0'],true],
    [['ip_a'=>'198.51.100.1','port_a'=>'0'],false], [['port_a'=>'00000'],true],
    [['port_b'=>'443'],true], [['port_a'=>'443','port_b'=>'443'],false],
    [['protocol'=>'tcp'],true], [['protocol'=>'UDP'],false], [['scope'=>'ports'],true], [['scope'=>'ip-only'],false],
] as [$fields,$expected]) i9check(i9filter(i9query($fields),$d)===$expected,'filter '.json_encode($fields));
$i6=i9decoded(['src'=>'2001:db8::1','dst'=>'2001:db8::2']);
i9check(i9filter(i9query(['ip_a'=>'2001:0db8:0:0:0:0:0:1']),$i6),'IPv6 canonical equivalence');
i9check(!i9filter(i9query(['ip_a'=>'::ffff:192.0.2.1']),$d),'IPv4 mapped address distinct');
foreach ([['fragmented'=>true],['transport_header_valid'=>false],['transport_status'=>'truncated_header','transport_header_valid'=>false]] as $extra) {
    $bad=i9decoded($extra);
    i9check(!i9filter(i9query(['port_a'=>'443']),$bad),'invalid port not inferred');
    i9check(i9filter(i9query(['scope'=>'ip-only','ip_a'=>'192.0.2.1']),$bad),'IP-only group');
}
$bad=i9decoded(['decode_status'=>'malformed']);
i9check(!i9filter(i9query(['ip_a'=>'192.0.2.1']),$bad),'malformed IP excluded');
i9check(i9filter(i9query(['protocol'=>'TCP']),$bad),'category retained');
$arp=['protocol'=>'ARP','decode_status'=>'ok','arp_sender_ip'=>'192.0.2.1'];
i9check(!i9filter(i9query(['ip_a'=>'192.0.2.1']),$arp),'ARP not attributed as IP packet');
i9check(i9filter(i9query(['protocol'=>'ARP']),$arp),'ARP category');
foreach ([
    ['ip_a'=>'example.test'],['ip_a'=>'192.0.2.0/24'],['ip_a'=>['192.0.2.1']],['ip_a'=>null],['ip_a'=>str_repeat('a',65)],
    ['port_a'=>'65536'],['port_a'=>'-1'],['port_b'=>'1.5'],['port_b'=>'123456'],['port_a'=>[]],
    ['protocol'=>'<script>'],['protocol'=>'TCP UDP'],['page'=>'0'],['page'=>'4001'],['page'=>'1e3'],['page'=>['1']],
    ['scope'=>'invalid'],['scope'=>'ip-only','port_a'=>'0'],
] as $fields) {
    try { i9query($fields); i9check(false,'invalid accepted'); }
    catch (InvalidArgumentException $e) { i9check(true,'invalid rejected'); }
}
foreach ([1,2,3,4] as $page) {
    $inspector=new PacketInspector(i9query(['page'=>(string)$page,'protocol'=>'TCP']));
    for ($i=1;$i<=245;++$i) $inspector->observe(i9packet($i),$i%2===0?$d:$arp);
    $result=$inspector->summary();
    i9check($result['seen']===245 && $result['matched']===122 && $result['page_count']===3,'exact match totals');
    $expected=$page===1?range(2,100,2):($page===2?range(102,200,2):($page===3?range(202,244,2):[]));
    i9check(array_column($result['rows'],'number')===$expected,'page in capture order');
    i9check(count($result['rows'])<=50,'page cap');
    i9check(!str_contains(json_encode($result,JSON_THROW_ON_ERROR),'synthetic-private-marker'),'raw content excluded');
}
$inspector=new PacketInspector(i9query(['page'=>'4000']));
for ($i=1;$i<=200000;++$i) $inspector->observe(i9packet($i),$d);
$result=$inspector->summary();
i9check($result['matched']===200000 && $result['page_count']===4000,'production record cap');
i9check(count($result['rows'])===50 && $result['rows'][0]['number']===199951 && $result['rows'][49]['number']===200000,'last full page');
i9check(!array_key_exists('raw',$result['rows'][0]),'allowlist');
unset($inspector,$result);

$path=tempnam(sys_get_temp_dir(),'pcap-m09-');
if ($path===false) throw new RuntimeException('Fixture creation failed');
try {
    $frame=hex2bin('450000280000000040060000c0000201c6336402').pack('nnNNnnnn',0,443,1,0,0x5010,8192,0,0);
    $header=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
    file_put_contents($path,$header.pack('VVVV',5,1,40,60).$frame.pack('VVVV',3,2,40,40).$frame);
    $capture=(new Analyzer())->analyze($path,i9query(['port_a'=>'0']));
    $r=$capture['inspector'];
    i9check($capture['packets']===2 && $r['seen']===2 && $r['matched']===2,'reader match totals');
    i9check($r['rows'][0]['offset']===24 && $r['rows'][1]['offset']===80,'classic byte offsets');
    i9check($r['rows'][0]['timestamp_ns']===5000001000 && $r['rows'][0]['sport']===0,'exact observed time and port zero');
    i9check($r['rows'][0]['section']===null,'classic no fabricated interface');
    $filtered=(new Analyzer())->analyze($path,i9query(['protocol'=>'UDP']));
    i9check($filtered['inspector']['matched']===0 && $filtered['packets']===2 && $filtered['analytics']===$capture['analytics'],'filter does not change capture summary');
} finally { unlink($path); }

echo "M09 packet inspector regression: $checks assertions passed.\n";
