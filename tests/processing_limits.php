<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\Analysis\ProcessingOptions;
use PcapLookup\Analysis\ProcessingBudget;
use PcapLookup\Analysis\InspectorQuery;

$checks=0;
function m12check(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('M12 assertion failed: '.$label);
    ++$checks;
}
function m12options(array $fields=[]): ProcessingOptions {
    $input=[];
    foreach ($fields as $key=>$value) $input['processing_'.$key]=$value;
    return ProcessingOptions::fromInput($input);
}
function m12files(): array {
    $root=ini_get('upload_tmp_dir')?:sys_get_temp_dir();
    $files=glob(rtrim($root,DIRECTORY_SEPARATOR).'/pcap-aggregate-*')?:[];
    sort($files); return $files;
}
function m12frame(int $src,int $dst,int $port): string {
    return hex2bin('450000280000000040060000').pack('NN',$src,$dst).pack('nnNNnnnn',0,$port,1,0,0x5010,8192,0,0);
}
foreach ([
    ['backend'=>'other'],['backend'=>[]],['file_bytes'=>'23'],['file_bytes'=>'16777217'],
    ['packets'=>'0'],['packets'=>'200001'],['groups'=>'10001'],['groups'=>[]],['seconds'=>'121'],
    ['seconds'=>'0'],['seconds'=>'1e2'],['packets'=>null],['packets'=>1],
] as $fields) {
    try { m12options($fields); m12check(false,'invalid config accepted'); }
    catch (InvalidArgumentException $e) { m12check(true,'invalid config rejected'); }
}
m12check(m12options()->backend==='memory' && m12options()->limits['packets']===200000,'default limits');
m12check(ProcessingOptions::sqliteAvailable(),'CI PDO SQLite required');
$before=m12files();
$file=tempnam(sys_get_temp_dir(),'pcap-m12-');
if ($file===false) throw new RuntimeException('Fixture creation failed');
try {
    $raw=pack('VvvVVVV',0xa1b23c4d,2,4,0,0,65535,101);
    $frames=[
        m12frame(0xc6120001,0xc6120002,443),
        m12frame(0xc6120002,0xc6120001,443),
        m12frame(0xc6120001,0xc6120001,0),
        m12frame(0xc6120003,0xc6120002,53),
    ];
    foreach ($frames as $i=>$f) $raw.=pack('VVVV',4-$i,$i,strlen($f),strlen($f)+$i).$f;
    file_put_contents($file,$raw);
    $progress=[];
    $query=InspectorQuery::fromInput([]);
    $memory=(new Analyzer())->analyze($file,$query,null,m12options(),function($p) use (&$progress){$progress[]=$p;});
    $sqlite=(new Analyzer())->analyze($file,$query,null,m12options(['backend'=>'sqlite']));
    m12check($memory['processing']['backend']==='memory' && $sqlite['processing']['backend']==='sqlite','backend evidence');
    m12check($sqlite['processing']['packets_processed']===4 && $sqlite['processing']['captured_bytes_processed']===160,'processed counts');
    unset($memory['processing'],$sqlite['processing']);
    m12check($memory===$sqlite,'all summary fields exactly equivalent');
    m12check(count($progress)===2 && $progress[0]===['packets'=>0,'captured_bytes'=>0,'complete'=>false] && $progress[1]===['packets'=>4,'captured_bytes'=>160,'complete'=>true],'progress start/completion');
    m12check(m12files()===$before,'SQLite cleanup on success');
    foreach (['memory','sqlite'] as $backend) {
        foreach ([
            [['file_bytes'=>'24'],'Configured capture byte limit exceeded.'],
            [['packets'=>'2'],'Configured packet limit exceeded.'],
            [['groups'=>'1'],'IP endpoint group limit exceeded.'],
        ] as [$fields,$expected]) {
            try { (new Analyzer())->analyze($file,null,null,m12options(['backend'=>$backend]+$fields)); m12check(false,'limit accepted'); }
            catch (RuntimeException $e) { m12check($e->getMessage()===$expected,'limit rejected '.$backend); }
            m12check(m12files()===$before,'cleanup after limit');
        }
        $calls=0;
        $completed=false;
        try {
            (new Analyzer())->analyze($file,null,null,m12options(['backend'=>$backend]),
                function($p) use (&$completed){$completed=$p['complete'];},function() use (&$calls){return ++$calls>=5;});
            m12check(false,'cancellation ignored');
        } catch (RuntimeException $e) { m12check($e->getMessage()==='Analysis cancelled.' && !$completed,'cooperative cancellation '.$backend); }
        m12check(m12files()===$before,'cleanup after cancellation');
    }
    file_put_contents($file,substr($raw,0,-1));
    try { (new Analyzer())->analyze($file,null,null,m12options(['backend'=>'sqlite'])); m12check(false,'truncated capture accepted'); }
    catch (RuntimeException $e) { m12check(true,'truncated capture rejected'); }
    m12check(m12files()===$before,'cleanup after malformed capture');
} finally { unlink($file); }
$budget=new ProcessingBudget(m12options(['seconds'=>'1']));
usleep(1100000);
try { $budget->checkpoint(); m12check(false,'deadline ignored'); }
catch (RuntimeException $e) { m12check($e->getMessage()==='Analysis deadline exceeded.','cooperative deadline'); }
echo "M12 processing regression: $checks assertions passed.\n";
