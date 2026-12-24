<?php
declare(strict_types=1);
session_start();
require dirname(__DIR__).'/src/Analyzer.php';
use PcapLookup\Analyzer;
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'");
$_SESSION['csrf']??=bin2hex(random_bytes(32));$error='';$data=null;
if(($_SERVER['REQUEST_METHOD']??'GET')==='POST'){
    if(!hash_equals($_SESSION['csrf'],(string)($_POST['csrf']??''))){http_response_code(403);$error='Invalid form token. Refresh and retry.';}
    elseif(!isset($_FILES['capture'])||!is_array($_FILES['capture'])||$_FILES['capture']['error']!==UPLOAD_ERR_OK){$error='File upload failed. Check PHP upload limits.';}
    elseif($_FILES['capture']['size']<24||$_FILES['capture']['size']>16*1024*1024||!is_uploaded_file($_FILES['capture']['tmp_name'])){$error='Please upload a valid PCAP smaller than 16 MiB.';}
    else{
        $path=$_FILES['capture']['tmp_name'];$fp=fopen($path,'rb');$magic=$fp?bin2hex(fread($fp,4)):'';if($fp)fclose($fp);
        if(!in_array($magic,['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d'],true))$error='This alpha accepts classic PCAP only; PCAPNG is planned for M03.';
        else try{$data=(new Analyzer())->analyze($path);}catch(Throwable $e){$error='Could not parse capture: '.$e->getMessage();}
    }
}
function esc(string $s):string{return htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function tbl(array $rows):void{foreach(array_slice($rows,0,100,true) as $k=>$v)echo '<tr><td>'.esc((string)$k).'</td><td>'.number_format((int)$v).'</td></tr>';}
?><!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PCAP Lookup | Web Security Insights</title><link rel="stylesheet" href="assets/app.css"></head><body><main>
<header><p class="overline">MALOY ROY ORKO · WEB SECURITY INSIGHTS</p><h1>PCAP <span>Lookup</span></h1><p>Understand which IP addresses communicated, which protocols they used, and how much traffic they exchanged.</p></header>
<section class="panel"><h2>Analyze network traffic</h2><p>Offline-first, local processing in raw PHP. Uploads are read from PHP's temporary directory, not intentionally saved by this application.</p><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="<?=esc($_SESSION['csrf'])?>"><label for="capture">PCAP capture</label><input type="file" id="capture" name="capture" accept=".pcap,.cap" required><button>Analyze PCAP</button></form><?php if($error):?><p class="error" role="alert"><?=esc($error)?></p><?php endif;?></section>
<?php if($data):?>
<div class="stats"><div><small>Packets</small><strong><?=number_format($data['packets'])?></strong></div><div><small>Captured bytes</small><strong><?=number_format($data['bytes'])?></strong></div><div><small>Wire bytes</small><strong><?=number_format($data['wire_bytes'])?></strong></div><div><small>Source IPs</small><strong><?=count($data['sources'])?></strong></div></div>
<p class="meta">Link type: <?=$data['metadata']['link_type']?> · First timestamp: <?=$data['start']!==null?esc(gmdate('Y-m-d H:i:s',(int)$data['start']).' UTC'):'None'?></p>
<?php foreach($data['warnings'] as $warning):?><p class="warning"><?=esc($warning)?></p><?php endforeach;?>
<div class="grid"><?php foreach(['protocols'=>'Transport protocols','sources'=>'Source IP addresses','destinations'=>'Destination IP addresses','ports'=>'Destination ports'] as $key=>$title):?><section class="panel"><h2><?=esc($title)?></h2><table><thead><tr><th>Name</th><th>Packets</th></tr></thead><tbody><?php tbl($data[$key]);?></tbody></table></section><?php endforeach;?></div>
<section class="panel"><h2>IP conversations</h2><p>Bidirectional endpoint pairs. Directional bytes, TLS/DNS inspection and PCAPNG are future milestones.</p><div class="scroll"><table><thead><tr><th>Endpoints and protocol</th><th>Packets</th><th>Captured bytes</th></tr></thead><tbody><?php foreach(array_slice($data['conversations'],0,200,true) as $key=>$v):?><tr><td><?=esc($key)?></td><td><?=number_format($v['packets'])?></td><td><?=number_format($v['bytes'])?></td></tr><?php endforeach;?></tbody></table></div></section>
<?php endif;?>
<footer>Created by <strong>Maloy Roy Orko</strong> · Web Security Insights · Alpha version: partial protocol decoding, no application inspection.</footer>
</main></body></html>
