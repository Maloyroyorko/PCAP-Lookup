<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\ConversationAggregator;

$checks=0;
function ccheck(bool $ok,string $label):void {
    global $checks;
    if (!$ok) throw new RuntimeException('M06 assertion failed: '.$label);
    ++$checks;
}
function cobserve(ConversationAggregator $a,string $src,string $dst,string $proto,int $cap,int $wire,?int $ns,?int $sp=null,?int $dp=null,array $extra=[]):void {
    $a->observe($extra+['src'=>$src,'dst'=>$dst,'protocol'=>$proto,'decode_status'=>'ok','sport'=>$sp,'dport'=>$dp,'transport_header_valid'=>$sp!==null&&$dp!==null],$cap,$wire,$ns);
}
function creconcile(array $r,string $label):void {
    foreach (['packets','bytes','wire_bytes'] as $field) {
        ccheck($r[$field]===$r['a_to_b_'.$field]+$r['b_to_a_'.$field]+$r['same_endpoint_'.$field],$label.' direction '.$field);
    }
    ccheck($r['packets']===$r['timed_packets']+$r['untimed_packets'],$label.' timing counts');
}
function ctotals(array $s):void {
    foreach (['ip_pairs','conversations'] as $bucket) {
        foreach ($s[$bucket] as $key=>$r) creconcile($r,$key);
        foreach (['packets','bytes','wire_bytes'] as $field)
            ccheck(array_sum(array_column($s[$bucket],$field))===$s['conversation_totals'][$field],$bucket.' reconciliation '.$field);
    }
    foreach (['sent','received'] as $dir) foreach (['packets','bytes','wire_bytes'] as $field)
        ccheck(array_sum(array_column($s['endpoints'],$dir.'_'.$field))===$s['conversation_totals'][$field],$dir.' host reconciliation '.$field);
}

$a=new ConversationAggregator();
cobserve($a,'198.51.100.2','192.0.2.1','TCP',60,80,20,443,12345);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',40,60,10,12345,443);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',20,30,null,12345,443);
cobserve($a,'192.0.2.1','198.51.100.2','UDP',30,30,15,12345,443);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',20,20,21,12345,443,['transport_header_valid'=>false]);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',20,20,22,12345,443,['fragmented'=>true]);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',20,20,23,12345,null);
cobserve($a,'192.0.2.1','198.51.100.2','ICMP',28,28,-5);
cobserve($a,'192.0.2.1','192.0.2.1','UDP',40,40,1,100,200);
cobserve($a,'192.0.2.1','192.0.2.1','UDP',41,42,2,200,100);
cobserve($a,'192.0.2.1','192.0.2.1','UDP',42,43,3,100,100);
cobserve($a,'192.0.2.1','203.0.113.3','UDP',10,11,4,0,0);
cobserve($a,'192.0.2.1','203.0.113.3','UDP',10,11,5);
cobserve($a,'2001:0db8:0:0:0:0:0:1','2001:db8::2','TCP',80,100,-10,443,53);
cobserve($a,'2001:db8::2','2001:db8::1','TCP',80,100,-20,53,443);
cobserve($a,'2001:db8::1:443','2001:db8::2:53','TCP',40,40,null);
cobserve($a,'::ffff:192.0.2.1','::ffff:198.51.100.2','TCP',60,60,0,12345,443);
cobserve($a,'192.0.2.1','198.51.100.2','TCP',40,40,99,12345,443,['decode_status'=>'malformed']);
cobserve($a,'invalid','198.51.100.2','TCP',40,40,100,12345,443);
cobserve($a,'192.0.2.1','2001:db8::2','TCP',40,40,100,12345,443);
$a->observe(['protocol'=>'ARP','decode_status'=>'ok'],20,20,null);
$s=$a->summary();
ctotals($s);
ccheck($s['conversation_totals']['packets']===17,'only valid IP observations');
ccheck(count($s['ip_pairs'])===6 && count($s['endpoints'])===9 && count($s['conversations'])===11,'unique observed groups');
$r=$s['conversations']['192.0.2.1:12345 | 198.51.100.2:443 | TCP'];
ccheck($r['packets']===3 && $r['bytes']===120 && $r['wire_bytes']===170,'reverse traffic coalesces');
ccheck($r['a_to_b_packets']===2 && $r['a_to_b_bytes']===60 && $r['a_to_b_wire_bytes']===90,'forward traffic');
ccheck($r['b_to_a_packets']===1 && $r['b_to_a_bytes']===60 && $r['b_to_a_wire_bytes']===80,'reverse traffic');
ccheck($r['first_ns']===10 && $r['last_ns']===20 && $r['timed_packets']===2 && $r['untimed_packets']===1,'out of order and untimed bounds');
ccheck($r['port_scope']==='ports','validated port scope');
$r=$s['conversations']['192.0.2.1 | 198.51.100.2 | TCP'];
ccheck($r['packets']===3 && $r['port_scope']==='ip-only','invalid, fragment and partial ports not attributed');
ccheck($s['conversations']['192.0.2.1:12345 | 198.51.100.2:443 | UDP']['packets']===1,'protocol separation');
ccheck($s['ip_pairs']['192.0.2.1 | 198.51.100.2']['packets']===8,'pair combines observed protocols');
$r=$s['conversations']['192.0.2.1:100 | 192.0.2.1:200 | UDP'];
ccheck($r['a_to_b_packets']===1 && $r['b_to_a_packets']===1 && $r['same_endpoint_packets']===0,'same IP different ports');
$r=$s['conversations']['192.0.2.1:100 | 192.0.2.1:100 | UDP'];
ccheck($r['same_endpoint_packets']===1 && $r['same_endpoint_bytes']===42 && $r['same_endpoint_wire_bytes']===43,'identical endpoint');
ccheck($s['ip_pairs']['192.0.2.1 | 192.0.2.1']['same_endpoint_packets']===3,'identical host pair');
ccheck($s['endpoints']['192.0.2.1']['peers']===2 && $s['endpoints']['192.0.2.1']['self_packets']===3,'distinct peers exclude self');
ccheck($s['endpoints']['192.0.2.1']['first_ns']===-5 && $s['endpoints']['192.0.2.1']['last_ns']===23,'host time bounds');
ccheck($s['sources']['192.0.2.1']===12 && $s['destinations']['192.0.2.1']===4,'source and destination counts');
ccheck(isset($s['conversations']['192.0.2.1:0 | 203.0.113.3:0 | UDP'],$s['conversations']['192.0.2.1 | 203.0.113.3 | UDP']),'port zero distinct from absent');
$r=$s['conversations']['[2001:db8::1]:443 | [2001:db8::2]:53 | TCP'];
ccheck($r['packets']===2 && $r['a_to_b_packets']===1 && $r['b_to_a_packets']===1,'canonical IPv6 spelling and ports');
ccheck($r['first_ns']===-20 && $r['last_ns']===-10,'negative exact times');
$r=$s['conversations']['2001:db8::1:443 | 2001:db8::2:53 | TCP'];
ccheck($r['first_ns']===null && $r['last_ns']===null && $r['untimed_packets']===1,'IPv6 portless cannot collide and no invented time');
ccheck(isset($s['endpoints']['::ffff:192.0.2.1'],$s['endpoints']['192.0.2.1']),'mapped IPv6 separate from IPv4');

function cthrows(callable $f,string $message):void{
    $error=null;try{$f();}catch(RuntimeException $e){$error=$e->getMessage();}
    ccheck($error!==null && str_contains($error,$message),'expected cap/error '.$message);
}
$e=new ConversationAggregator(2);
cobserve($e,'192.0.2.1','192.0.2.2','UDP',10,10,1,1,2);
cthrows(fn()=>cobserve($e,'192.0.2.3','192.0.2.4','UDP',10,10,1,1,2),'endpoint group limit');
cobserve($e,'192.0.2.2','192.0.2.1','TCP',10,10,1,2,1);
cthrows(fn()=>cobserve($e,'192.0.2.1','192.0.2.2','ICMP',10,10,1),'Conversation group limit');
ccheck($e->summary()['conversation_totals']['packets']===2,'limit failures leave totals intact');
$e=new ConversationAggregator(2);
cobserve($e,'192.0.2.1','192.0.2.1','ICMP',10,10,1);
cobserve($e,'192.0.2.2','192.0.2.2','ICMP',10,10,1);
cthrows(fn()=>cobserve($e,'192.0.2.1','192.0.2.2','ICMP',10,10,1),'IP pair group limit');
ccheck($e->summary()['conversation_totals']['packets']===2,'pair cap atomic');
cthrows(fn()=>new ConversationAggregator(0),'Invalid conversation group limit');
cthrows(fn()=>new ConversationAggregator(10001),'Invalid conversation group limit');
cthrows(fn()=>cobserve($e,'192.0.2.1','192.0.2.1','ICMP',20,10,1),'Invalid conversation byte counts');

// PCAP end-to-end using only synthetic documentation-prefix addresses.
function cip4(string $src,string $dst,int $sp,int $dp):string {
    return pack('CCnnnCCn',0x45,0,28,1,0,64,17,0).inet_pton($src).inet_pton($dst).pack('nnnn',$sp,$dp,8,0);
}
function cip6(string $src,string $dst,int $sp,int $dp):string {
    return pack('NnCC',0x60000000,8,17,64).inet_pton($src).inet_pton($dst).pack('nnnn',$sp,$dp,8,0);
}
function cfile(string $bytes,callable $f):void {
    $path=tempnam(sys_get_temp_dir(),'m06-');
    if($path===false) throw new RuntimeException('Cannot create fixture');
    try{if(file_put_contents($path,$bytes)!==strlen($bytes)) throw new RuntimeException('Fixture write failed');$f((new Analyzer())->analyze($path));}
    finally{unlink($path);}
}
$forward=cip4('192.0.2.1','198.51.100.2',100,200);
$reverse=cip4('198.51.100.2','192.0.2.1',200,100);
$v6=cip6('2001:db8::2','2001:db8::1',9,8);
$frames=[[$forward,5,40],[$reverse,1,30],[$v6,2,48],['x',3,1]];
$classic=pack('VvvVVVV',0xa1b23c4d,2,4,0,0,65535,101);
foreach($frames as [$bytes,$ns,$wire]) $classic.=pack('VVVV',10,$ns,strlen($bytes),$wire).$bytes;
cfile($classic,function(array $s):void{
    ctotals($s);
    ccheck($s['packets']===4 && $s['conversation_totals']===['packets'=>3,'bytes'=>104,'wire_bytes'=>118],'classic capture totals');
    ccheck($s['unassigned_ip_totals']===['packets'=>1,'bytes'=>1,'wire_bytes'=>1],'unassigned totals');
    $r=$s['conversations']['192.0.2.1:100 | 198.51.100.2:200 | UDP'];
    ccheck($r['first_ns']===10000000001 && $r['last_ns']===10000000005,'exact nanosecond bounds');
    ccheck($r['a_to_b_wire_bytes']===40 && $r['b_to_a_wire_bytes']===30,'wire vs captured');
    ccheck($s['conversations']['[2001:db8::1]:8 | [2001:db8::2]:9 | UDP']['b_to_a_packets']===1,'IPv6 canonical reverse');
});

// PCAPNG mixed interfaces, section byte orders and untimed SPB.
function cblock(int $type,string $body,bool $be=false):string {
    $fmt=$be?'N':'V';$len=12+strlen($body);return pack($fmt.$fmt,$type,$len).$body.pack($fmt,$len);
}
function csection(bool $be):string{
    return cblock(0x0a0d0d0a,$be?pack('NnnNN',0x1a2b3c4d,1,0,0xffffffff,0xffffffff):pack('VvvVV',0x1a2b3c4d,1,0,0xffffffff,0xffffffff),$be);
}
function cidb(bool $be):string{
    return cblock(1,$be?pack('nnN',101,0,65535):pack('vvV',101,0,65535),$be);
}
function cepb(int $id,int $ticks,string $bytes,bool $be):string{
    $fmt=$be?'N':'V';return cblock(6,pack(str_repeat($fmt,5),$id,0,$ticks,strlen($bytes),strlen($bytes)).$bytes.str_repeat("\0",(-strlen($bytes))&3),$be);
}
$ng=csection(false).cidb(false).cidb(false).cepb(1,9,$forward,false)
    .cblock(3,pack('V',strlen($reverse)).$reverse).csection(true).cidb(true).cepb(0,1,$reverse,true);
cfile($ng,function(array $s):void{
    ctotals($s);
    ccheck($s['packets']===3 && count($s['metadata']['interfaces'])===3 && $s['metadata']['sections']===2,'mixed PCAPNG input');
    $r=$s['conversations']['192.0.2.1:100 | 198.51.100.2:200 | UDP'];
    ccheck($r['packets']===3 && $r['a_to_b_packets']===1 && $r['b_to_a_packets']===2,'collapse across observed interfaces');
    ccheck($r['first_ns']===1000 && $r['last_ns']===9000 && $r['untimed_packets']===1,'SPB omission from time bounds');
    ccheck($s['unassigned_ip_totals']===['packets'=>0,'bytes'=>0,'wire_bytes'=>0],'all IP packets accounted');
});
// Exercise all production group caps together without keeping packet contents.
$stress = new ConversationAggregator();
cobserve($stress,'192.0.2.1','192.0.2.1','UDP',28,28,0,100,100);
for($i=0;$i<9999;++$i){
    $peer='198.18.'.intdiv($i,256).'.'.($i%256);
    cobserve($stress,'192.0.2.1',$peer,'UDP',28,32,$i,100,200);
}
$large=$stress->summary();
ccheck(count($large['endpoints'])===10000 && count($large['ip_pairs'])===10000 && count($large['conversations'])===10000,'production group caps accepted exactly');
ccheck($large['endpoints']['192.0.2.1']['peers']===9999 && $large['conversation_totals']===['packets'=>10000,'bytes'=>280000,'wire_bytes'=>319996],'cap totals');
cthrows(fn()=>cobserve($stress,'192.0.2.1','198.19.0.1','UDP',28,28,1,100,200),'endpoint group limit');
cthrows(fn()=>cobserve($stress,'192.0.2.1','198.18.0.0','TCP',40,40,1,100,200),'Conversation group limit');
ccheck($stress->summary()['conversation_totals']['packets']===10000,'production cap rejection preserves totals');
echo "M06 group-cap peak PHP allocation: ".memory_get_peak_usage(true)." bytes.\n";
echo "M06 conversation regression: $checks assertions passed.\n";
