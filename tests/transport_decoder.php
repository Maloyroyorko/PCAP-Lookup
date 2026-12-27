<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';
use PcapLookup\Analyzer;
use PcapLookup\Decode\TransportDecoder;

$checks=0;
function tcheck(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M05 assertion failed: '.$label);
    ++$checks;
}
function tip4(string $body,int $proto,int $flags=0,?int $declared=null): string {
    return pack('CCnnnCCn',0x45,0,20+($declared??strlen($body)),1,$flags,64,$proto,0)
        .inet_pton('192.0.2.1').inet_pton('198.51.100.2').$body;
}
function tip6(string $body,int $proto,?int $declared=null): string {
    return pack('NnCC',0x60000000,$declared??strlen($body),$proto,64)
        .inet_pton('2001:db8::1').inet_pton('2001:db8::2').$body;
}
function ttcp(int $offset=5,int $flags=0x12,string $options='',string $body=''): string {
    return pack('nnNNCCnnn',12345,443,0xffffffff,0x80000000,($offset<<4)|(($flags>>8)&1),$flags&255,8192,0,0).$options.$body;
}
function tudp(int $length=8,string $body=''): string { return pack('nnnn',12345,53,$length,0).$body; }
function ticmp(int $type,int $code=0,string $rest=''): string { return pack('CCn',$type,$code,0).$rest; }
function tdecode(string $bytes): array { return Analyzer::decode($bytes,101); }
function tbad(array $d,string $status,string $label): void {
    tcheck(($d['transport_status']??null)===$status,$label.' status: '.($d['transport_status']??'none'));
    tcheck(!($d['transport_header_valid']??false) && !isset($d['sport']) && !isset($d['dport']),'no invalid ports: '.$label);
    tcheck(!isset($d['tcp_flags']) && !isset($d['icmp_type']) && !isset($d['transport_declared_length']),'no invalid metadata: '.$label);
}
function tlength(array $d,string $protocol,int $header,int $declared,int $captured,string $status='ok'): void {
    tcheck($d['transport_protocol']===$protocol && $d['transport_status']===$status && $d['transport_header_valid'],'valid '.$protocol);
    tcheck($d['transport_header_length']===$header && $d['transport_declared_length']===$declared && $d['transport_captured_length']===$captured,'lengths '.$protocol);
    tcheck($d['transport_declared_body_bytes']===$declared-$header && $d['transport_captured_body_bytes']===$captured-$header,'body lengths '.$protocol);
}
foreach ([false,true] as $v6) {
    $ip=static fn(string $b,int $p,?int $len=null):string=>$v6?tip6($b,$p,$len):tip4($b,$p,0,$len);
    $d=tdecode($ip(ttcp(5,0x1ff,'','TEST'),6));
    tlength($d,'TCP',20,24,24);
    tcheck($d['sport']===12345 && $d['dport']===443,'TCP ports');
    tcheck($d['tcp_flags_mask']===0x1ff && $d['tcp_flags']===array_values(TransportDecoder::TCP_FLAGS),'all nine flag bits');
    tcheck($d['tcp_window']===8192 && $d['tcp_sequence']===4294967295 && $d['tcp_acknowledgment']===2147483648,'unsigned header fields');
    foreach (TransportDecoder::TCP_FLAGS as $bit=>$flag) {
        $d=tdecode($ip(ttcp(5,$bit),6));
        tcheck($d['tcp_flags']===[$flag] && $d['tcp_flags_mask']===$bit,'isolated flag '.$flag);
    }
    tcheck(tdecode($ip(ttcp(5,0),6))['tcp_flags']===[],'zero flags');
    $d=tdecode($ip(ttcp(6,0x10,"\x01\x00\x00\x00",'AB'),6));
    tlength($d,'TCP',24,26,26);
    $d=tdecode($ip(ttcp(15,0x10,str_repeat("\x01",40)),6));
    tlength($d,'TCP',60,60,60);
    tlength(tdecode($ip(ttcp(6,0x10,"\x02\x04\x00\x00"),6)),'TCP',24,24,24);
    foreach ([0,4] as $offset) tbad(tdecode($ip(ttcp($offset),6)),'malformed','TCP offset too small');
    tbad(tdecode($ip(ttcp(6),6)),'malformed','TCP offset beyond declared');
    tbad(tdecode($ip(ttcp(6),6,24)),'truncated_header','TCP options truncated');
    tbad(tdecode($ip(ttcp(6,0,"\x02\x01\x00\x00"),6)),'malformed','TCP option length too small');
    tbad(tdecode($ip(ttcp(6,0,"\x02\x05\x00\x00"),6)),'malformed','TCP option overruns header');
    tbad(tdecode($ip(ttcp(6,0,"\x01\x01\x01\x02"),6)),'malformed','TCP final incomplete option');
    for($n=0;$n<20;++$n) {
        tbad(tdecode($ip(substr(ttcp(),0,$n),6,20)),'truncated_header','TCP captured prefix '.$n);
        tbad(tdecode($ip(substr(ttcp(),0,$n),6)),'malformed','TCP declared prefix '.$n);
    }
    $d=tdecode($ip(ttcp(5,0x10,'','AB'),6,24));
    tlength($d,'TCP',20,24,22,'truncated_body');
    tcheck($d['dport']===443 && $d['decode_status']==='truncated','complete header with truncated body');
    tbad(tdecode($ip(ttcp(),6,0)),'malformed','TCP outside IP length');

    $d=tdecode($ip(tudp(12,'TEST'),17));
    tlength($d,'UDP',8,12,12);
    tcheck($d['sport']===12345 && $d['dport']===53 && $d['udp_length']===12,'UDP fields');
    tlength(tdecode($ip(tudp(),17)),'UDP',8,8,8);
    $d=tdecode($ip(tudp(12,'AB'),17,12));
    tlength($d,'UDP',8,12,10,'truncated_body');
    $d=tdecode($ip(tudp(8,'PAD'),17));
    tlength($d,'UDP',8,8,8);
    tcheck($d['udp_trailing_ip_bytes']===3,'UDP trailing IP bytes excluded');
    foreach([0,1,7,9,65535] as $len) tbad(tdecode($ip(tudp($len),17)),'malformed','UDP invalid length '.$len);
    for($n=0;$n<8;++$n) {
        tbad(tdecode($ip(substr(tudp(),0,$n),17,8)),'truncated_header','UDP captured prefix '.$n);
        tbad(tdecode($ip(substr(tudp(),0,$n),17)),'malformed','UDP declared prefix '.$n);
    }
    $proto=$v6?58:1;
    $name=$v6?'ICMPv6':'ICMP';
    foreach($v6?[128,129]:[0,8] as $type) {
        $echo=ticmp($type,0,pack('nn',65535,42).'AB');
        $d=tdecode($ip($echo,$proto));
        tlength($d,$name,8,10,10);
        tcheck($d['icmp_type']===$type && $d['icmp_code']===0 && $d['icmp_echo_identifier']===65535 && $d['icmp_echo_sequence']===42,'echo fields');
        tcheck(!isset($d['sport']) && !isset($d['dport']),'ICMP no ports');
        tlength(tdecode($ip(substr($echo,0,8),$proto,10)),$name,8,10,8,'truncated_body');
        for($n=0;$n<8;++$n) {
            tbad(tdecode($ip(substr($echo,0,$n),$proto,8)),'truncated_header','ICMP captured prefix '.$n);
            tbad(tdecode($ip(substr($echo,0,$n),$proto)),'malformed','ICMP declared prefix '.$n);
        }
    }
    $err=ticmp($v6?1:3,1,str_repeat("\0",4).'TEST');
    $d=tdecode($ip($err,$proto));
    tlength($d,$name,8,12,12);
    tcheck(!isset($d['icmp_echo_identifier']) && $d['icmp_code']===1,'error common fields only');
    $d=tdecode($ip(ticmp(200,255),$proto));
    tlength($d,$name,4,4,4);
    tcheck($d['icmp_type']===200 && $d['icmp_code']===255,'unknown ICMP common header');
}
foreach ([0x2000,1] as $flags) tbad(tdecode(tip4(ttcp(5,0x12,'','TEST'),6,$flags)),'fragmented','IPv4 fragment');
foreach ([1,8] as $field) tbad(tdecode(tip6(pack('CCnN',6,0,$field,1).ttcp(5,0x12,'','TEST'),44)),'fragmented','IPv6 fragment');
$d=tdecode(tip6(pack('CCnN',17,0,0,1).tudp(),44));
tlength($d,'UDP',8,8,8);
tcheck($d['atomic_fragment'] && $d['dport']===53,'IPv6 atomic fragment');
$d=tdecode(tip6(pack('CC',6,0).str_repeat("\0",6).ttcp(),60));
tlength($d,'TCP',20,20,20);
tcheck($d['ip_header_length']===48,'transport excludes IPv6 extension');
tcheck(tdecode(tip4('TEST',99))['transport_status']==='not_applicable','unknown protocol');
tbad(TransportDecoder::decode('x','TCP',2,1,2),'malformed','invalid internal bounds');

// End-to-end totals: valid, truncated, malformed, fragmented and non-applicable.
$frames=[
    tip4(ttcp(5,0x12,'','TEST'),6),tip4(ttcp(5,0x12,'','AB'),6,0,24),tip4(ttcp(0),6),
    tip4(tudp(12,'TESTPAD'),17),tip4(substr(tudp(),0,4),17,0,8),tip4(tudp(12),17),
    tip4(ticmp(8,0,pack('nn',1,2)),1),tip6(ticmp(128,0,pack('nn',1,2)),58),
    tip4(ttcp(5,0x12,'','TEST'),6,0x2000),"\x10",
];
$cap=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
foreach($frames as $frame) $cap.=pack('VVVV',1,0,strlen($frame),strlen($frame)).$frame;
$path=tempnam(sys_get_temp_dir(),'m05-');
if($path===false) throw new RuntimeException('Cannot create fixture');
try {
    if(file_put_contents($path,$cap)!==strlen($cap)) throw new RuntimeException('Fixture write failed');
    $s=(new Analyzer())->analyze($path);
    tcheck($s['packets']===10 && array_sum($s['transport_statuses'])===10,'transport statuses reconcile');
    foreach(['ok'=>4,'truncated_body'=>1,'malformed'=>2,'truncated_header'=>1,'fragmented'=>1,'not_applicable'=>1] as $status=>$count)
        tcheck($s['transport_statuses'][$status]===$count,'aggregate status '.$status);
    tcheck($s['transport_stats']['TCP']===['observed'=>3,'valid_headers'=>2,'declared_bytes'=>48,'captured_bytes'=>46,'declared_body_bytes'=>8,'captured_body_bytes'=>6],'TCP aggregate lengths');
    tcheck($s['transport_stats']['UDP']===['observed'=>3,'valid_headers'=>1,'declared_bytes'=>12,'captured_bytes'=>12,'declared_body_bytes'=>4,'captured_body_bytes'=>4],'UDP aggregate lengths');
    tcheck($s['transport_stats']['ICMP']['valid_headers']===1 && $s['transport_stats']['ICMPv6']['valid_headers']===1,'ICMP totals');
    tcheck($s['tcp_flags']===['ACK'=>2,'SYN'=>2],'flags overlap but exclude invalid/fragmented headers');
    tcheck($s['icmp_types']===['ICMP 8/0'=>1,'ICMPv6 128/0'=>1],'type/code totals');
    tcheck($s['ports']===[443=>2,53=>1],'validated destination port counts');
    tcheck($s['bytes']===array_sum(array_map('strlen',$frames)),'capture bytes unchanged');
} finally { unlink($path); }
echo "M05 transport regression: $checks assertions passed.\n";
