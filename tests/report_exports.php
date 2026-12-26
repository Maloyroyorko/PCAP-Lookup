<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';
require_once dirname(__DIR__).'/src/Report/ReportBuilder.php';
require_once dirname(__DIR__).'/src/Report/ReportWriter.php';
require_once dirname(__DIR__).'/src/View/ReportView.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\InspectorQuery;
use PcapLookup\Report\ReportBuilder;
use PcapLookup\Report\ReportWriter;
use PcapLookup\View\ReportView;

$checks=0;
function r11check(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M11 assertion failed: '.$label);
    ++$checks;
}
function r11flatten(mixed $value,string $path=''): array {
    if (is_array($value) && $value!==[]) {
        $result=[];
        foreach ($value as $key=>$child) $result+=r11flatten($child,$path.'/'.str_replace(['~','/'],['~0','~1'],(string)$key));
        return $result;
    }
    return [$path=>$value];
}
function r11read(string $csv): array {
    $f=fopen('php://memory','w+');
    fwrite($f,$csv); rewind($f);
    r11check(fgetcsv($f,0,',','"','')===['path','value_type','value'],'CSV header');
    $map=[];
    while (($row=fgetcsv($f,0,',','"',''))!==false) {
        if (count($row)!==3) throw new RuntimeException('Invalid CSV row.');
        [$path,$type,$value]=$row;
        $map[$path]=match($type) {
            'null'=>null,'integer'=>(int)$value,'boolean'=>$value==='true','empty_array'=>[],
            'string_escaped'=>substr($value,1),'string'=>$value,default=>throw new RuntimeException('Invalid CSV type.'),
        };
    }
    fclose($f); return $map;
}
$path=tempnam(sys_get_temp_dir(),'pcap-m11-');
if ($path===false) throw new RuntimeException('Fixture creation failed');
try {
    $body="GET /synthetic-private-marker HTTP/1.1\r\nHost: example.test\r\n\r\n";
    $frame=hex2bin('450000280000000040060000c0000201c6336402');
    $frame=substr_replace($frame,pack('n',40+strlen($body)),2,2).pack('nnNNnnnn',40000,443,1,0,0x5010,8192,0,0).$body;
    $raw=pack('VvvVVVV',0xa1b23c4d,2,4,0,0,65535,101);
    $raw.=pack('VVVV',5,1,strlen($frame),strlen($frame)+5).$frame;
    $raw.=pack('VVVV',3,2,strlen($frame),strlen($frame)).$frame;
    file_put_contents($path,$raw);
    $data=(new Analyzer())->analyze($path,InspectorQuery::fromInput([]));
    $data['capture_identity']=['sha256'=>hash_file('sha256',$path),'file_bytes'=>strlen($raw)];
    $data['raw']='synthetic-private-marker';
    $data['filename']='private-file.pcap';
    $data['inspector']['rows'][0]['raw']='synthetic-private-marker';
    $data['analytics']['protocols'][0]['payload']='synthetic-private-marker';
    $data['anomalies']['rules'][0]['evidence']['raw']='synthetic-private-marker';
    $report=ReportBuilder::build($data);
    r11check($report['capture']['sha256']===hash('sha256',$raw),'capture hash');
    r11check($report['capture']['file_bytes']===strlen($raw),'capture size');
    r11check($report['capture']['first_timestamp_ns']==='3000000002' && $report['capture']['last_timestamp_ns']==='5000000001','exact timestamp strings');
    r11check($report['totals']===['packets'=>2,'bytes'=>2*strlen($frame),'wire_bytes'=>2*strlen($frame)+5],'capture totals');
    foreach ($report['distributions'] as $rows) foreach ($report['totals'] as $field=>$value) {
        r11check(array_sum(array_column($rows,$field))===$value,'distribution total '.$field);
    }
    foreach ($report['totals'] as $field=>$value) {
        r11check(array_sum(array_column($report['timeline']['buckets'],$field))+$report['timeline']['untimed'][$field]===$value,'timeline total '.$field);
        r11check($report['ip_summary']['grouped'][$field]+$report['ip_summary']['unassigned'][$field]===$value,'IP total '.$field);
    }
    r11check(count($report['anomalies']['rules'])===5,'rule evidence present');
    $json=ReportWriter::json($report); $csv=ReportWriter::csv($report);
    r11check(json_decode($json,true,512,JSON_THROW_ON_ERROR)===$report,'JSON exact round trip');
    r11check(r11read($csv)===r11flatten($report),'CSV typed round trip');
    ob_start(); ReportView::render($report); $html=ob_get_clean();
    foreach ([$json,$csv,$html] as $output) {
        r11check(str_contains($output,hash('sha256',$raw)),'hash in report');
        r11check(!str_contains($output,'synthetic-private-marker') && !str_contains($output,'example.test') && !str_contains($output,'private-file.pcap'),'no raw/filename disclosure');
    }
    r11check(str_contains($html,'Print / Save PDF') && str_contains($html,'assets/report.css'),'print layout');
    foreach (['identity','distribution','timeline','category','rule','ip'] as $which) {
        $bad=$data;
        switch ($which) {
            case 'identity': $bad['capture_identity']['sha256']='bad'; break;
            case 'distribution': ++$bad['analytics']['senders'][0]['packets']; break;
            case 'timeline': ++$bad['analytics']['timeline']['buckets'][0]['packets']; break;
            case 'category': ++$bad['protocols']['TCP']; break;
            case 'rule': ++$bad['anomalies']['counts']['threshold_met']; break;
            case 'ip': ++$bad['unassigned_ip_totals']['packets']; break;
        }
        try { ReportBuilder::build($bad); r11check(false,'invalid report accepted'); }
        catch (RuntimeException $e) { r11check(true,'inconsistent report rejected '.$which); }
    }
    // Preserve exact signed nanoseconds and prevent spreadsheet formula evaluation.
    $sample=['=literal',' +literal','-9223372036854775808','@literal',"\ttext","\rtext","\ntext","\u{FEFF}=literal",'ordinary','quoted,"text"','path/key'=>['tilde~key'=>null],[]];
    $encoded=ReportWriter::csv($sample);
    r11check(substr_count($encoded,'string_escaped')===8,'formula-like fields escaped');
    r11check(r11read($encoded)===r11flatten($sample),'escaped values reversibly decoded');
    $data['start_ns']=PHP_INT_MIN; $data['end_ns']=PHP_INT_MAX;
    $r=ReportBuilder::build($data);
    r11check($r['capture']['first_timestamp_ns']==='-9223372036854775808','signed ns minimum exact');
    r11check($r['capture']['last_timestamp_ns']==='9223372036854775807','signed ns maximum exact');
    r11check(r11read(ReportWriter::csv($r))===r11flatten($r),'signed timestamps round trip');
} finally { unlink($path); }
echo "M11 reports regression: $checks assertions passed.\n";
