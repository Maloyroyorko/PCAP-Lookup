<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\ProcessingOptions;

$backend=$argv[1]??'memory';
$options=ProcessingOptions::fromInput(['processing_backend'=>$backend]);
$path=tempnam(sys_get_temp_dir(),'pcap-m12-bench-');
if ($path===false) throw new RuntimeException('Fixture creation failed');
$root=ini_get('upload_tmp_dir')?:sys_get_temp_dir();
$before=glob(rtrim($root,DIRECTORY_SEPARATOR).'/pcap-aggregate-*')?:[];
sort($before);
try {
    // 200,000 records and 9,999 distinct source hosts/port-aware groups; one shared destination.
    // Generate incrementally so the benchmark does not allocate the capture as a string.
    $f=fopen($path,'wb');
    if ($f===false) throw new RuntimeException('Could not open fixture.');
    fwrite($f,pack('VvvVVVV',0xa1b23c4d,2,4,0,0,65535,101));
    for ($i=0;$i<200000;++$i) {
        $group=$i%9999+1;
        $frame=hex2bin('450000280000000040060000').pack('NN',0xc6120000+$group,0xc6130000)
            .pack('nnNNnnnn',40000,10000+$group,1,0,0x5010,8192,0,0);
        fwrite($f,pack('VVVV',1+intdiv($i,1000),$i%1000,40,60).$frame);
    }
    fclose($f);
    $start=hrtime(true);
    $progress=0;
    $result=(new Analyzer())->analyze($path,null,null,$options,function($p) use (&$progress){++$progress;});
    $ms=(int)((hrtime(true)-$start)/1000000);
    $peak=memory_get_peak_usage(true);
    // Explicit regression ceilings, not a cross-machine performance promise.
    if ($result['packets']!==200000 || $result['bytes']!==8000000 || $result['wire_bytes']!==12000000
        || count($result['endpoints'])!==10000 || count($result['ip_pairs'])!==9999 || count($result['conversations'])!==9999
        || $result['conversation_totals']['packets']!==200000 || $progress!==202
        || $peak>128*1024*1024 || $ms>120000) throw new RuntimeException('M12 stress regression failed.');
    $after=glob(rtrim($root,DIRECTORY_SEPARATOR).'/pcap-aggregate-*')?:[]; sort($after);
    if ($after!==$before) throw new RuntimeException('M12 stress cleanup failed.');
    echo 'M12 benchmark '.json_encode(['backend'=>$backend,'records'=>200000,'endpoints'=>10000,'groups'=>9999,'file_bytes'=>filesize($path),'elapsed_ms'=>$ms,'peak_php_bytes'=>$peak,'progress_callbacks'=>$progress],JSON_THROW_ON_ERROR)."\n";
} finally { unlink($path); }
