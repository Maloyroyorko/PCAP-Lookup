<?php
declare(strict_types=1);
require_once dirname(__DIR__).'/src/Analyzer.php';
require_once dirname(__DIR__).'/src/Http/UploadController.php';
require_once dirname(__DIR__).'/src/View/InspectorView.php';
use PcapLookup\Analyzer;
use PcapLookup\PcapReader;
use PcapLookup\PcapngReader;
use PcapLookup\Analysis\ProcessingOptions;
use PcapLookup\Http\UploadController;
use PcapLookup\Report\ReportWriter;
use PcapLookup\View\InspectorView;

$checks=0;
function check13(bool $ok,string $label): void {
    global $checks;
    if (!$ok) throw new LogicException('M13 assertion failed: '.$label);
    ++$checks;
}
function block13(int $type,string $body): string {
    $size=12+strlen($body);
    return pack('VV',$type,$size).$body.pack('V',$size);
}
function files13(): array {
    $root=ini_get('upload_tmp_dir')?:sys_get_temp_dir();
    $files=glob(rtrim($root,DIRECTORY_SEPARATOR).'/pcap-aggregate-*')?:[];
    sort($files);
    return $files;
}
set_error_handler(static function(int $severity,string $message,string $file,int $line): bool {
    if (!(error_reporting() & $severity)) return false;
    throw new ErrorException($message,0,$severity,$file,$line);
});
$frame=hex2bin('450000280000000040060000c0000201c6336402').pack('nnNNnnnn',40000,443,1,0,0x5010,8192,0,0);
$classic=pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
$record=pack('VVVV',1,0,strlen($frame),strlen($frame)).$frame;
$shb=block13(0x0a0d0d0a,pack('VvvVV',0x1a2b3c4d,1,0,0xffffffff,0xffffffff));
$idb=block13(1,pack('vvV',101,0,65535));
$epb=block13(6,pack('VVVVV',0,0,1,strlen($frame),strlen($frame)).$frame);
$corpus=[
    [new PcapReader(),$classic.$record.$record,[24=>0,80=>1,136=>2]],
    [new PcapngReader(),$shb.$idb.$epb.$epb,[28=>0,48=>0,120=>1,192=>2]],
];
$path=tempnam(sys_get_temp_dir(),'pcap-m13-');
if ($path===false) throw new RuntimeException('Fixture creation failed.');
$before=files13();
try {
    // Every byte-prefix of two tiny normal fixtures, including clean boundaries.
    foreach ($corpus as [$reader,$bytes,$boundaries]) {
        check13(array_key_last($boundaries)===strlen($bytes),'fixture length');
        for ($length=0;$length<=strlen($bytes);++$length) {
            file_put_contents($path,substr($bytes,0,$length));
            $seen=0;
            $result=null;
            try { $result=$reader->read($path,static function(array $packet) use (&$seen): void { ++$seen; }); }
            catch (RuntimeException $error) {
                check13(!array_key_exists($length,$boundaries),'unexpected clean-boundary rejection '.$length);
            }
            if ($result!==null) {
                check13(array_key_exists($length,$boundaries),'partial container accepted '.$length);
                check13($result['packets']===$boundaries[$length] && $seen===$boundaries[$length],'exact prefix totals '.$length);
            }
        }
    }
    foreach (['memory','sqlite'] as $backend) {
        $options=ProcessingOptions::fromInput(['processing_backend'=>$backend]);
        foreach ([true,false,true] as $complete) {
            file_put_contents($path,$classic.$record.($complete?$record:substr($record,0,-1)));
            clearstatcache(true,$path);
            $finished=false;
            $data=null;
            try {
                $data=(new Analyzer())->analyze($path,null,null,$options,static function(array $progress) use (&$finished): void {
                    $finished=$progress['complete'];
                });
            } catch (RuntimeException $error) {
                check13(!$complete,'valid capture rejected');
            }
            check13($complete?($data!==null && $data['packets']===2 && $finished):($data===null && !$finished),'atomic result '.$backend);
            check13(files13()===$before,'temporary cleanup '.$backend);
        }
        $limited=ProcessingOptions::fromInput(['processing_backend'=>$backend,'processing_packets'=>'1']);
        $rejected=false;
        try { (new Analyzer())->analyze($path,null,null,$limited); }
        catch (RuntimeException $error) { $rejected=$error->getMessage()==='Configured packet limit exceeded.'; }
        check13($rejected,'packet budget enforced '.$backend);
        check13(files13()===$before,'budget cleanup '.$backend);
    }
    $controller=new UploadController();
    $post=['csrf'=>'synthetic-test-token'];
    $server=['REQUEST_METHOD'=>'POST'];
    foreach ([UPLOAD_ERR_INI_SIZE=>413,UPLOAD_ERR_FORM_SIZE=>413,UPLOAD_ERR_PARTIAL=>400,UPLOAD_ERR_NO_FILE=>400,UPLOAD_ERR_NO_TMP_DIR=>400,UPLOAD_ERR_CANT_WRITE=>400,UPLOAD_ERR_EXTENSION=>400] as $error=>$status) {
        $result=$controller->handle($server,$post,['capture'=>['error'=>$error]],$post['csrf']);
        check13($result['status']===$status && $result['data']===null,'upload error mapping '.$error);
    }
    $result=$controller->handle($server,$post,['capture'=>['error'=>UPLOAD_ERR_OK,'tmp_name'=>$path]],$post['csrf']);
    check13($result['status']===400 && $result['data']===null,'PHP upload provenance required');
    check13(is_file($path),'ordinary local fixture preserved');

    // Harmless text must remain text in attribute contexts.
    $label='Sample <label> & "quoted"';
    ob_start();
    InspectorView::fields(['ip_a'=>$label]);
    InspectorView::hostButton($label);
    $html=ob_get_clean();
    $encoded=htmlspecialchars($label,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    check13(str_contains($html,'value="'.$encoded.'"'),'form value escaped');
    check13(str_contains($html,'data-ip-a="'.$encoded.'"'),'preset attribute escaped');
    check13(!str_contains($html,$label),'raw label not emitted');

    $values=['-label','+label','@label','=label','  -label',"line one\nline two",'quoted,"label"'];
    $csv=ReportWriter::csv($values);
    $stream=fopen('php://memory','w+');
    fwrite($stream,$csv); rewind($stream);
    check13(fgetcsv($stream,0,',','"','')===['path','value_type','value'],'CSV header');
    foreach ($values as $index=>$value) {
        $row=fgetcsv($stream,0,',','"','');
        $expected=$index<5?['/'.$index,'string_escaped',"'".$value]:['/'.$index,'string',$value];
        check13($row===$expected,'CSV typed encoding '.$index);
    }
    check13(fgetcsv($stream,0,',','"','')===false,'CSV row boundary');
    fclose($stream);
    check13(json_decode(ReportWriter::json($values),true,512,JSON_THROW_ON_ERROR)===$values,'JSON text round-trip');
} finally {
    unlink($path);
    restore_error_handler();
}
echo "M13 security regression: $checks assertions passed.\n";
