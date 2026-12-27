<?php
declare(strict_types=1);
require dirname(__DIR__).'/src/Analyzer.php';
use PcapLookup\Analyzer;
function fixture(bool $be):string{
    $u16=$be?'n':'v';$u32=$be?'N':'V';
    $header=hex2bin($be?'a1b2c3d4':'d4c3b2a1').pack($u16,2).pack($u16,4).pack($u32,0).pack($u32,0).pack($u32,65535).pack($u32,1);
    $packet=hex2bin('00112233445566778899aabb0800450000280000000040060000c0000201c6336402').pack('nnNNnnnn',12345,443,0,0,0x5010,8192,0,0);
    return $header.pack($u32,1700000000).pack($u32,123456).pack($u32,strlen($packet)).pack($u32,strlen($packet)).$packet;
}
foreach([false,true] as $be){
    $path=tempnam(sys_get_temp_dir(),'pcap-fixture-');file_put_contents($path,fixture($be));
    try{
        $s=(new Analyzer())->analyze($path);
        if($s['packets']!==1||($s['protocols']['TCP']??0)!==1||($s['sources']['192.0.2.1']??0)!==1||($s['destinations']['198.51.100.2']??0)!==1||($s['ports']['443']??0)!==1)throw new RuntimeException('Fixture values differ from expectations.');
        if(abs($s['start']-1700000000.123456)>0.00001)throw new RuntimeException('Timestamp mismatch.');
        echo ($be?'Big':'Little')." endian PCAP OK\n";
    }finally{unlink($path);}
}
echo "All smoke tests passed.\n";
