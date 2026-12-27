<?php
declare(strict_types=1);

require_once dirname(__DIR__).'/src/Analyzer.php';
use PcapLookup\Analyzer;
use PcapLookup\Decode\ApplicationClassifier;

$checks = 0;
set_error_handler(static function(int $severity, string $message): never {
    throw new RuntimeException($message);
});
function acheck(bool $condition, string $label): void {
    global $checks;
    if (!$condition) throw new RuntimeException('M07 assertion failed: '.$label);
    ++$checks;
}
function aframe(string $body, int $sport, int $dport, bool $tcp = true, int $flags = 0): string {
    $transport = $tcp ? pack('nnNNnnnn', $sport, $dport, 1, 0, 0x5010, 8192, 0, 0)
        : pack('nnnn', $sport, $dport, 8 + strlen($body), 0);
    return pack('CCnnnCCn', 0x45, 0, 20+strlen($transport)+strlen($body), 0, $flags, 64, $tcp?6:17, 0)
        .inet_pton('192.0.2.1').inet_pton('198.51.100.2').$transport.$body;
}
function aexpect(string $frame, string $basis, string $name, ?string $kind = null): void {
    $d = Analyzer::decode($frame, 101);
    acheck(($d['application_basis']??'not_applicable') === $basis, 'basis '.$basis);
    acheck(($d['application_protocol']??'Unclassified') === $name, 'protocol '.$name);
    acheck(($d['application_kind']??null) === $kind, 'kind '.($kind??'none'));
}
$q = pack('nnnnnn', 1, 0x0100, 1, 0, 0, 0)."\x07example\x04test\x00".pack('nn',1,1);
$r = pack('nnnnnn', 1, 0x8180, 1, 1, 0, 0).substr($q,12)."\xc0\x0c".pack('nnNn',1,1,60,4).inet_pton('192.0.2.3');
$request = "GET /synthetic-private-marker HTTP/1.1\r\nHost: example.test\r\n\r\n";
$response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
$hello = "\x03\x03".str_repeat("\0",32)."\0".pack('n',2)."\x13\x01\x01\x00";
$tls = "\x16\x03\x03".pack('n',strlen($hello)+4)."\x01\x00".pack('n',strlen($hello)).$hello;
aexpect(aframe($q,40000,53,false),'observed_signature','DNS','Query');
aexpect(aframe($r,53,40000,false),'observed_signature','DNS','Response');
aexpect(aframe(pack('n',strlen($q)).$q,40000,53),'observed_signature','DNS','Query');
aexpect(aframe($request,40000,18080),'observed_signature','HTTP/1','Request');
aexpect(aframe($response,80,40000),'observed_signature','HTTP/1','Response');
aexpect(aframe($tls,40000,18443),'observed_signature','TLS','ClientHello');
aexpect(aframe('not a signature',40000,443),'port_hint','TLS');
aexpect(aframe('',40000,53,false),'port_hint','DNS');
aexpect(aframe('unknown',40000,40001),'unknown','Unclassified');
aexpect(aframe('unknown',53,443),'port_hint','Ambiguous');
aexpect(aframe('unknown',40000,443,false),'port_hint','QUIC/HTTPS');
aexpect(aframe($q,40000,40001,false),'unknown','Unclassified');
aexpect(aframe($request,40000,80,false),'unknown','Unclassified');
aexpect(aframe(str_repeat('a',ApplicationClassifier::MAX_BODY+1),40000,80),'port_hint','HTTP/1');
aexpect(aframe($q,40000,53,false,0x2000),'not_applicable','Unclassified');
aexpect(substr(aframe($request,40000,80),0,-1),'port_hint','HTTP/1');
aexpect(aframe("GET / HTTP/2.0\r\n\r\n",40000,80),'port_hint','HTTP/1');
aexpect(aframe("GET / HTTP/1.1\r\n",40000,80),'port_hint','HTTP/1');
aexpect(aframe("HTTP/1.1 999 X\r\n\r\n",80,40000),'port_hint','HTTP/1');
aexpect(aframe(substr_replace($q,pack('n',129),4,2),40000,53,false),'port_hint','DNS');
aexpect(aframe(substr_replace($q,"\xc0\x0c",12,2),40000,53,false),'port_hint','DNS');
aexpect(aframe($q."\0",40000,53,false),'port_hint','DNS');
aexpect(aframe(pack('n',strlen($q)+1).$q,40000,53),'port_hint','DNS');
aexpect(aframe(substr_replace($tls,"\x02",5,1),40000,443),'port_hint','TLS');
foreach ([[$q,53,false],[$r,53,false],[$tls,443,true],[$request,80,true]] as [$body,$port,$tcp]) {
    for ($i=0;$i<strlen($body);++$i) {
        // HTTP only requires a full header signature (not the body).
        $part = substr($body,0,$i);
        $d = Analyzer::decode(aframe($part,40000,$port,$tcp),101);
        acheck(($d['application_basis']??null)==='port_hint','truncated signature prefix '.$i);
    }
}
$fixtures = [
    aframe($q,40000,53,false), aframe($r,53,40000,false),
    aframe($request,40000,18080), aframe($tls,40000,18443),
    aframe('unknown',40000,443), aframe('unknown',40000,40001),
    aframe($q,40000,53,false,0x2000),
];
$path = tempnam(sys_get_temp_dir(),'pcap-m07-');
if ($path === false) throw new RuntimeException('Could not create fixture');
try {
    $capture = pack('VvvVVVV',0xa1b2c3d4,2,4,0,0,65535,101);
    foreach ($fixtures as $frame) $capture .= pack('VVVV',1,0,strlen($frame),strlen($frame)).$frame;
    file_put_contents($path,$capture);
    $s=(new Analyzer())->analyze($path);
    acheck($s['packets']===7 && array_sum($s['application_basis'])===7,'packet evidence reconciliation');
    acheck($s['application_basis']===['observed_signature'=>4,'port_hint'=>1,'unknown'=>1,'not_applicable'=>1],'exclusive evidence categories');
    acheck($s['application_observed']===['DNS'=>2,'HTTP/1'=>1,'TLS'=>1],'observed totals');
    acheck($s['application_hints']===['TLS'=>1],'separate port hints');
    acheck(array_sum($s['application_kinds'])===4,'signature kinds reconcile');
    acheck(!str_contains(json_encode($s,JSON_THROW_ON_ERROR),'synthetic-private-marker'),'no request target in summary');
    acheck(!str_contains(json_encode($s,JSON_THROW_ON_ERROR),'example.test'),'no domain in summary');
} finally { unlink($path); }
restore_error_handler();
echo "M07 application regression: $checks assertions passed.\n";
