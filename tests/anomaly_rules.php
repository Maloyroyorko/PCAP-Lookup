<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\AnomalyThresholds;
use PcapLookup\Analysis\AnomalyRules;

$checks=0;
function a10check(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M10 assertion failed: '.$label);
    ++$checks;
}
function a10config(array $fields=[]): AnomalyThresholds {
    $input=[];
    foreach ($fields as $key=>$value) $input['anomaly_'.$key]=$value;
    return AnomalyThresholds::fromInput($input);
}
function a10capture(): array {
    return [
        'packets'=>100,'bytes'=>10000,'wire_bytes'=>12000,
        'protocols'=>['TCP'=>80,'UDP'=>20],'transport_stats'=>['TCP'=>['valid_headers'=>80]],
        'tcp_flags'=>['RST'=>20,'ACK'=>40],'ports'=>array_fill(0,50,1),
        'analytics'=>['timeline'=>['width_seconds'=>1,'untimed'=>['packets'=>10],
            'buckets'=>[['start_seconds'=>0,'packets'=>20],['start_seconds'=>1,'packets'=>60],['start_seconds'=>2,'packets'=>10]]]],
        'sources'=>['192.0.2.1'=>100],'raw'=>'synthetic-private-marker',
    ];
}
function a10rules(array $capture,?AnomalyThresholds $config=null): array {
    return array_column(AnomalyRules::evaluate($capture,$config??a10config())['rules'],null,'id');
}

$c=a10capture();
$res=AnomalyRules::evaluate($c,a10config());
$r=array_column($res['rules'],null,'id');
a10check(count($r)===5 && array_sum($res['counts'])===5,'fixed rule count and reconciliation');
a10check($res['counts']===['threshold_met'=>3,'below_threshold'=>2,'insufficient_data'=>0],'default rule status totals');
a10check($r['tcp-reset-share']['status']==='threshold_met','inclusive reset boundary');
a10check($r['tcp-reset-share']['observed']==='25.00 %','reset share exact display');
a10check($r['tcp-reset-share']['evidence']['Numerator']===20 && $r['tcp-reset-share']['evidence']['Denominator']===80,'valid TCP denominator');
a10check($r['peak-time-bucket']['evidence']['Denominator']===90 && $r['peak-time-bucket']['evidence']['Untimed excluded']===10,'timed denominator');
a10check($r['peak-time-bucket']['evidence']['Peak UTC bucket start']==='1970-01-01 00:00:01 UTC','peak evidence time');
a10check($r['protocol-concentration']['status']==='below_threshold','protocol below default');
a10check($r['destination-port-diversity']['status']==='threshold_met','port count inclusive');
a10check($r['captured-volume']['status']==='below_threshold','byte threshold');
foreach ($r as $rule) {
    a10check($rule['caution']!=='' && $rule['evidence']!==[],'explanation and evidence present');
}
$json=json_encode($res,JSON_THROW_ON_ERROR);
a10check(!str_contains($json,'192.0.2.1') && !str_contains($json,'synthetic-private-marker'),'aggregate-only output');
$r=a10rules($c,a10config(['reset_percent'=>'26','peak_percent'=>'67','protocol_percent'=>'80','port_count'=>'51','captured_bytes'=>'10000']));
a10check($r['tcp-reset-share']['status']==='below_threshold','reset threshold override');
a10check($r['peak-time-bucket']['status']==='below_threshold' && $r['peak-time-bucket']['observed']==='66.67 %','exact comparison not display rounding');
a10check($r['protocol-concentration']['status']==='threshold_met','protocol override inclusive');
a10check($r['destination-port-diversity']['status']==='below_threshold','port override');
a10check($r['captured-volume']['status']==='threshold_met','captured byte threshold inclusive');
$r=a10rules($c,a10config(['minimum_packets'=>'101']));
foreach (['tcp-reset-share','peak-time-bucket','protocol-concentration','destination-port-diversity'] as $id) a10check($r[$id]['status']==='insufficient_data','minimum sample '.$id);
a10check($r['captured-volume']['status']==='below_threshold','volume does not require packet minimum');

$c2=$c;
$c2['analytics']['timeline']['buckets']=[['start_seconds'=>0,'packets'=>90]];
a10check(a10rules($c2)['peak-time-bucket']['status']==='insufficient_data','one bucket not a burst');
$c2['analytics']['timeline']['buckets']=[];
$c2['analytics']['timeline']['untimed']['packets']=100;
a10check(a10rules($c2)['peak-time-bucket']['status']==='insufficient_data','untimed only');
$c2=$c;
$c2['protocols']=['UDP'=>50,'TCP'=>50];
$c2['analytics']['timeline']['buckets']=[['start_seconds'=>-1,'packets'=>45],['start_seconds'=>-2,'packets'=>45]];
$c2['analytics']['timeline']['width_seconds']=2;
$r=a10rules($c2);
a10check($r['protocol-concentration']['evidence']['Dominant capture category']==='TCP','deterministic protocol tie');
a10check($r['peak-time-bucket']['evidence']['Peak UTC bucket start']==='1969-12-31 23:59:58 UTC','earliest peak tie');
a10check($r['peak-time-bucket']['evidence']['Bucket width (seconds)']===2,'adaptive bucket scope retained');
$empty=['packets'=>0,'bytes'=>0,'wire_bytes'=>0,'protocols'=>[],'transport_stats'=>[],'tcp_flags'=>[],'ports'=>[],
        'analytics'=>['timeline'=>['width_seconds'=>1,'untimed'=>['packets'=>0],'buckets'=>[]]]];
$r=a10rules($empty);
foreach ($r as $rule) a10check($rule['status']==='insufficient_data','empty capture');
a10check($r['tcp-reset-share']['observed']==='Not available','zero denominator');
foreach ([
    ['minimum_packets'=>'0'],['minimum_packets'=>'200001'],['minimum_packets'=>[]],['reset_percent'=>'101'],['reset_percent'=>'0'],
    ['peak_percent'=>'1e2'],['protocol_percent'=>'-1'],['port_count'=>'10001'],['captured_bytes'=>'16777217'],
    ['captured_bytes'=>null],['captured_bytes'=>''],['captured_bytes'=>'1.5'],['captured_bytes'=>1],['reset_percent'=>str_repeat('9',20)],
] as $fields) {
    try { a10config($fields); a10check(false,'invalid config accepted'); }
    catch (InvalidArgumentException $e) { a10check(true,'invalid config rejected'); }
}
foreach (['packets','tcp_flags','ports','protocols'] as $field) {
    $bad=$c;
    $bad[$field]=match($field) {'packets'=>1,'tcp_flags'=>['RST'=>81],'ports'=>[0=>101],'protocols'=>['TCP'=>99]};
    try { a10rules($bad); a10check(false,'invalid aggregate accepted'); }
    catch (RuntimeException $e) { a10check($e->getMessage()==='Anomaly aggregate totals do not reconcile.','invalid aggregate rejected'); }
}

// Actual synthetic classic PCAP, including exact thresholds and complete reader pipeline.
$path=tempnam(sys_get_temp_dir(),'pcap-m10-');
if ($path===false) throw new RuntimeException('Fixture creation failed');
try {
    $pcap=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
    for ($i=0;$i<8;++$i) {
        $frame=hex2bin('450000280000000040060000c0000201c6336402')
            .pack('nnNNnnnn',40000,443,1,0,$i<4?0x5014:0x5010,8192,0,0);
        $pcap.=pack('VVVV',$i<6?1:3,0,40,40).$frame;
    }
    file_put_contents($path,$pcap);
    $cfg=a10config(['minimum_packets'=>'1','reset_percent'=>'50','peak_percent'=>'75','protocol_percent'=>'100','port_count'=>'1','captured_bytes'=>'320']);
    $s=(new Analyzer())->analyze($path,null,$cfg);
    a10check($s['anomalies']['counts']['threshold_met']===5,'all actual fixture thresholds met');
    $r=array_column($s['anomalies']['rules'],null,'id');
    a10check($r['tcp-reset-share']['evidence']['Numerator']===4 && $r['tcp-reset-share']['evidence']['Denominator']===8,'decoded reset evidence');
    a10check($r['peak-time-bucket']['evidence']['Numerator']===6 && $r['peak-time-bucket']['evidence']['Denominator']===8,'decoded timeline evidence');
    a10check($s['packets']===8 && $s['bytes']===320,'aggregate unchanged');
} finally { unlink($path); }
echo "M10 anomaly rules regression: $checks assertions passed.\n";
