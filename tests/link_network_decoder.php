<?php
declare(strict_types=1);
require_once dirname(__DIR__) . '/src/Analyzer.php';

use PcapLookup\Analyzer;

$checks = 0;
function m04check(bool $ok, string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M04 assertion failed: ' . $label);
    ++$checks;
}
function m04ip4(string $payload, int $proto=6, int $flags=0, int $ihl=5, ?int $total=null): string {
    return pack('CCnnnCCn',0x40|$ihl,0,$total??($ihl*4+strlen($payload)),42,$flags,64,$proto,0)
        . inet_pton('192.0.2.1') . inet_pton('198.51.100.2') . str_repeat("\0",max(0,$ihl*4-20)) . $payload;
}
function m04ip6(string $payload,int $next=6,?int $length=null): string {
    return pack('NnCC',0x60000000,$length??strlen($payload),$next,64)
        . inet_pton('2001:db8::1') . inet_pton('2001:db8::2') . $payload;
}
function m04eth(int $type,string $payload): string {
    return hex2bin('00112233445566778899aabb') . pack('n',$type) . $payload;
}
function m04sll(int $type,string $payload): string {
    return pack('nnn',0,1,6) . str_repeat("\0",8) . pack('n',$type) . $payload;
}
function m04sll2(int $type,string $payload): string {
    return pack('nnNnCC',$type,0,7,1,4,6) . str_repeat("\0",8) . $payload;
}
function m04frag(int $next,int $field,string $payload): string {
    return pack('CCnN',$next,0,$field,123) . $payload;
}
function m04ext(int $next,int $length=0): string {
    return pack('CC',$next,$length) . str_repeat("\0",($length+1)*8-2);
}
function m04decode(string $frame,int $link): array { return Analyzer::decode($frame,$link); }
function m04category(string $frame,int $link,string $protocol,string $status): void {
    $d=m04decode($frame,$link);
    m04check($d['protocol']===$protocol && $d['decode_status']===$status,
        "$link $protocol/$status: got ".$d['protocol'].'/'.$d['decode_status']);
    if ($status !== 'ok') m04check(!isset($d['sport'],$d['dport']), 'no untrusted port attribution');
}
$tcp=pack('nnNNnnnn',12345,443,0,0,0x5010,8192,0,0);
$udp=pack('nnnn',12345,53,8,0);
$ipv4=m04ip4($tcp);
$ipv6=m04ip6($udp,17);
$forms=[
    [1,m04eth(0x0800,$ipv4),4], [1,m04eth(0x86dd,$ipv6),6],
    [113,m04sll(0x0800,$ipv4),4],[113,m04sll(0x86dd,$ipv6),6],
    [276,m04sll2(0x0800,$ipv4),4],[276,m04sll2(0x86dd,$ipv6),6],
    [0,pack('V',2).$ipv4,4],[0,pack('N',2).$ipv4,4],
    [108,pack('N',2).$ipv4,4],
    [101,$ipv4,4],[101,$ipv6,6],[228,$ipv4,4],[229,$ipv6,6],
];
foreach ([10,24,28,30] as $family) {
    $forms[]=[0,pack('V',$family).$ipv6,6];
    $forms[]=[0,pack('N',$family).$ipv6,6];
    $forms[]=[108,pack('N',$family).$ipv6,6];
}
foreach($forms as [$link,$frame,$v]){
    $d=m04decode($frame,$link);
    m04check($d['decode_status']==='ok' && $d['ip_version']===$v,'link/IP version');
    m04check($d['src']===($v===4?'192.0.2.1':'2001:db8::1'),'source');
    m04check($d['dst']===($v===4?'198.51.100.2':'2001:db8::2'),'destination');
    m04check($d['protocol']===($v===4?'TCP':'UDP') && $d['sport']===12345 && $d['dport']===($v===4?443:53),'basic ports');
}
$d=m04decode(m04eth(0x0800,$ipv4),1);
m04check($d['source_mac']==='66:77:88:99:aa:bb' && $d['destination_mac']==='00:11:22:33:44:55','Ethernet addresses');
$d=m04decode(m04sll2(0x0800,$ipv4),276);
m04check($d['interface_index']===7 && $d['cooked_packet_type']===4,'SLL2 metadata');

$vlan=pack('nnnn',0xb064,0x8100,200,0x0800).$ipv4;
foreach([[1,m04eth(0x88a8,$vlan)],[113,m04sll(0x88a8,$vlan)],[276,m04sll2(0x88a8,$vlan)]] as [$link,$frame]){
    $d=m04decode($frame,$link);
    m04check($d['protocol']==='TCP' && count($d['vlan_tags'])===2,'stacked VLAN');
    m04check($d['vlan_tags'][0]===['tpid'=>0x88a8,'id'=>100,'pcp'=>5,'dei'=>1] && $d['vlan_tags'][1]['id']===200,'VLAN fields');
}
m04category(m04eth(0x8100,"\0"),1,'TRUNCATED','truncated');
m04category(m04eth(0x8100,str_repeat(pack('nn',1,0x8100),9).$ipv4),1,'VLAN-LIMIT','limit');
$d=m04decode(m04eth(0x8100,str_repeat(pack('nn',1,0x8100),7).pack('nn',2,0x0800).$ipv4),1);
m04check(count($d['vlan_tags'])===8 && $d['protocol']==='TCP','VLAN boundary');
m04category(m04eth(100,str_repeat("\0",100)),1,'OTHER-L2','unsupported');
m04category('abc',147,'UNSUPPORTED-LINK','unsupported');
m04category(pack('V',999).$ipv4,0,'OTHER-L2','unsupported');
m04category(pack('V',2).$ipv4,108,'OTHER-L2','unsupported');
m04category(pack('V',2).$ipv6,0,'MALFORMED','malformed');
m04category("\x10",101,'MALFORMED','malformed');
m04category($ipv6,228,'MALFORMED','malformed');
m04category($ipv4,229,'MALFORMED','malformed');
foreach([1=>14,113=>16,276=>20,0=>4,108=>4,101=>1,228=>20,229=>40] as $link=>$min){
    for($i=0;$i<$min;++$i) m04category(str_repeat("\0",$i),$link,'TRUNCATED','truncated');
}

$arp=pack('nnCCn',1,0x0800,6,4,1).hex2bin('66778899aabb').inet_pton('192.0.2.1')
    .str_repeat("\0",6).inet_pton('192.0.2.2');
$d=m04decode(m04eth(0x0806,$arp),1);
m04check($d['protocol']==='ARP' && $d['arp_operation']===1,'ARP header');
m04check($d['arp_sender_ip']==='192.0.2.1' && $d['arp_target_ip']==='192.0.2.2','ARP protocol addresses');
m04check($d['arp_sender_mac']==='66:77:88:99:aa:bb' && !isset($d['src'],$d['dst']),'ARP not an IP conversation');
for($i=0;$i<strlen($arp);++$i) m04category(m04eth(0x0806,substr($arp,0,$i)),1,'TRUNCATED','truncated');
m04category(m04eth(0x0806,pack('nnCCn',1,0x0800,0,4,1)),1,'MALFORMED','malformed');

$d=m04decode(m04ip4($tcp,6,0,6),101);
m04check($d['ip_header_length']===24 && $d['dport']===443,'IPv4 options length');
m04category(m04ip4('',6,0,4),101,'MALFORMED','malformed');
m04category(m04ip4('',6,0,5,19),101,'MALFORMED','malformed');
m04category(substr(m04ip4($tcp,6,0,6),0,23),101,'TRUNCATED','truncated');
$d=m04decode(m04ip4('',6,0,5,20).$tcp,101);
m04check(!isset($d['dport']) && $d['decode_status']==='ok','ignore IPv4 trailing padding');
$d=m04decode(substr($ipv4,0,22),101);
m04check($d['decode_status']==='truncated' && !isset($d['dport']) && $d['src']==='192.0.2.1','truncated IPv4 body');
foreach([0x2000,1,0x2001] as $flags){
    $d=m04decode(m04ip4($udp,17,$flags),101);
    m04check($d['fragmented'] && $d['fragment_offset_bytes']===($flags&0x1fff)*8,'IPv4 fragment metadata');
    m04check($d['protocol']==='UDP' && !isset($d['sport'],$d['dport']),'IPv4 fragment ports suppressed');
}
m04category(m04ip4($udp,17,0x6000),101,'MALFORMED','malformed');
m04category(m04ip4('x',17,0x2000),101,'MALFORMED','malformed');
m04category(m04ip4($udp,17,0x8000),101,'MALFORMED','malformed');
m04category(m04ip4($udp,17,0x1fff),101,'MALFORMED','malformed');
m04category(m04ip4('x',17,0x1fff),101,'MALFORMED','malformed');
m04category(m04ip4('',1),101,'ICMP','ok');

$chain=m04ext(43).m04ext(60).m04ext(51).pack('CC',17,1).str_repeat("\0",10).$udp;
$d=m04decode(m04ip6($chain,0),101);
m04check($d['extensions']===[0,43,60,51] && $d['ip_header_length']===76,'IPv6 extension chain');
m04check($d['protocol']==='UDP' && $d['dport']===53,'IPv6 extension transport');
foreach([1,8,9] as $field){
    $d=m04decode(m04ip6(m04frag(17,$field,$udp),44),101);
    m04check($d['protocol']==='IPv6-FRAGMENT' && $d['fragmented'] && !isset($d['dport']),'IPv6 fragment ports suppressed');
    m04check($d['fragment_offset_bytes']===($field&0xfff8) && $d['fragment_next_header']===17 && $d['ip_header_length']===48,'IPv6 fragment fields');
}
$d=m04decode(m04ip6(m04frag(17,0,$udp),44),101);
m04check($d['atomic_fragment'] && !$d['fragmented'] && $d['dport']===53,'atomic fragment');
m04category(m04ip6(m04frag(44,0,m04frag(17,0,$udp)),44),101,'MALFORMED','malformed');
m04category(m04ip6(m04frag(17,1,'x'),44),101,'MALFORMED','malformed');
m04category(m04ip6(m04frag(17,8,''),44),101,'MALFORMED','malformed');
m04category(m04ip6(m04ext(0).m04ext(17).$udp,60),101,'MALFORMED','malformed');
m04category(m04ip6(m04ext(17,1),60,8),101,'MALFORMED','malformed');
m04category(m04ip6(substr(m04ext(17),0,4),60,8),101,'TRUNCATED','truncated');
m04category(m04ip6(pack('CC',17,0).str_repeat("\0",6),51),101,'MALFORMED','malformed');
m04category(m04ip6('',0),101,'IPv6-JUMBO-UNSUPPORTED','unsupported');
m04category(m04ip6('',59),101,'IPv6-NO-NEXT','ok');
m04category(m04ip6(str_repeat("\0",8),50),101,'ESP','ok');
m04category(m04ip6('',135),101,'IPv6-EXT-UNSUPPORTED','unsupported');
m04category(m04ip6('',58),101,'ICMPv6','ok');
m04category(m04ip6(str_repeat(m04ext(60),17).$udp,60),101,'IPv6-EXT-LIMIT','limit');
$d=m04decode(m04ip6(str_repeat(m04ext(60),15).m04ext(17).$udp,60),101);
m04check(count($d['extensions'])===16 && $d['dport']===53,'IPv6 extension limit boundary');
$d=m04decode(m04ip6('',17,0).$udp,101);
m04check(!isset($d['dport']),'ignore IPv6 trailing padding');
$d=m04decode(substr($ipv6,0,42),101);
m04check($d['decode_status']==='truncated' && !isset($d['dport']),'truncated IPv6 body');

// End-to-end classic PCAP with a VLAN frame, fragment, ARP, truncated frame and unknown EtherType.
$frames=[m04eth(0x8100,pack('nn',7,0x0800).$ipv4),m04eth(0x0800,m04ip4($udp,17,0x2000)),
    m04eth(0x0806,$arp),'x',m04eth(0x1234,'')];
$cap=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,1);
foreach($frames as $frame) $cap.=pack('VVVV',1,0,strlen($frame),strlen($frame)).$frame;
$path=tempnam(sys_get_temp_dir(),'m04-');
if($path===false) throw new RuntimeException('Cannot create fixture');
try{
    if(file_put_contents($path,$cap)!==strlen($cap)) throw new RuntimeException('Fixture write failed');
    $s=(new Analyzer())->analyze($path);
    m04check($s['packets']===5 && array_sum($s['protocols'])===5 && array_sum($s['decode_statuses'])===5,'all frames accounted');
    m04check($s['bytes']===array_sum(array_map('strlen',$frames)) && $s['wire_bytes']===$s['bytes'],'byte reconciliation');
    m04check($s['vlan_packets']===1 && $s['fragmented_packets']===1,'dashboard counts');
    m04check($s['decode_statuses']===['ok'=>3,'truncated'=>1,'unsupported'=>1],'status breakdown');
    m04check($s['sources']===['192.0.2.1'=>2] && $s['ports']===[443=>1],'no ARP/fragment port contamination');
}finally{unlink($path);}
echo "M04 link/network regression: $checks assertions passed.\n";
