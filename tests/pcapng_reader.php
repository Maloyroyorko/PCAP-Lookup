<?php
declare(strict_types=1);
require_once dirname(__DIR__) . '/src/Analyzer.php';
use PcapLookup\Analyzer;
use PcapLookup\PcapngReader;

$checks = 0;
function ngCheck(bool $ok, string $label): void {
    global $checks;
    if (!$ok) throw new RuntimeException('Assertion failed: ' . $label);
    ++$checks;
}
function ngFile(string $bytes, callable $test): void {
    $p = tempnam(sys_get_temp_dir(), 'pcapng-');
    if ($p === false) throw new RuntimeException('Cannot create fixture.');
    try {
        if (file_put_contents($p, $bytes) !== strlen($bytes)) throw new RuntimeException('Fixture write failed.');
        $test($p);
    } finally { unlink($p); }
}
function ng32(string $order, int ...$values): string { return pack($order . '*', ...$values); }
function ng16(string $order, int ...$values): string { return pack(($order === 'V' ? 'v' : 'n') . '*', ...$values); }
function ng64(string $order, int $high, int $low): string {
    return $order === 'V' ? ng32($order, $low, $high) : ng32($order, $high, $low);
}
function ngPad(string $s): string { return $s . str_repeat("\0", (4 - strlen($s) % 4) % 4); }
function ngBlock(string $order, int $type, string $body): string {
    $total = strlen($body) + 12;
    return ng32($order, $type, $total) . $body . ng32($order, $total);
}
function ngSHB(string $order, int $length = -1, int $major = 1): string {
    return ngBlock($order, 0x0a0d0d0a, ng32($order, 0x1a2b3c4d) . ng16($order, $major, 0)
        . ng64($order, $length < 0 ? 0xffffffff : 0, $length < 0 ? 0xffffffff : $length));
}
function ngOption(string $order, int $code, string $value): string {
    return ng16($order, $code, strlen($value)) . ngPad($value);
}
function ngIDB(string $order, int $link, int $snap, string $opts = ''): string {
    return ngBlock($order, 1, ng16($order, $link, 0) . ng32($order, $snap) . $opts);
}
function ngEPB(string $order, int $id, int $hi, int $lo, string $data, ?int $wire = null, string $opts = ''): string {
    return ngBlock($order, 6, ng32($order, $id, $hi, $lo, strlen($data), $wire ?? strlen($data)) . ngPad($data) . $opts);
}
function ngSPB(string $order, int $wire, string $data): string {
    return ngBlock($order, 3, ng32($order, $wire) . ngPad($data));
}
function ngReject(string $bytes, string $reason, int $visits = 0): void {
    ngFile($bytes, function (string $path) use ($reason, $visits): void {
        $seen = 0; $error = null;
        try { (new PcapngReader())->read($path, function () use (&$seen): void { ++$seen; }); }
        catch (RuntimeException $e) { $error = $e->getMessage(); }
        ngCheck($error !== null && str_contains($error, $reason), 'reject ' . $reason . ': ' . ($error ?? 'no error'));
        ngCheck($seen === $visits, 'complete prior packets only');
    });
}

$ip = hex2bin('450000280000000040060000c0000201c6336402') . pack('nnNNnnnn',12345,443,0,0,0x5010,8192,0,0);
$ether = hex2bin('00112233445566778899aabb0800') . $ip;
foreach (['V','N'] as $order) {
    $other = $order === 'V' ? 'N' : 'V';
    $opts = ngOption($order, 9, chr(9)) . ngOption($order, 14, ng64($order, 0, 1)) . ngOption($order, 0, '');
    $bin = ngOption($order, 9, chr(128 + 10)) . ngOption($order, 14, ng64($order, 0xffffffff, 0xfffffffe));
    $section = ngIDB($order, 1, 65535) . ngIDB($order, 101, 0, $opts) . ngIDB($order, 147, 3, $bin)
        . ngEPB($order, 0, 0, 1000001, $ether, 60)
        . ngEPB($order, 1, 0, 2, $ip, null, ngOption($order, 1, 'x'))
        . ngEPB($order, 2, 0, 1025, 'abc', 5)
        . ngSPB($order, strlen($ether), $ether)
        . ngBlock($order, 0x12345678, "test");
    $bytes = ngSHB($order, strlen($section)) . $section
        . ngSHB($other) . ngIDB($other, 101, 40, ngOption($other, 9, chr(12)))
        . ngEPB($other, 0, 0xffffffff, 0xffffffff, $ip);
    ngFile($bytes, function (string $path) use ($order, $ether, $ip): void {
        $packets = [];
        $meta = (new PcapngReader())->read($path, function (array $p) use (&$packets): void { $packets[] = $p; });
        ngCheck($meta['format'] === 'PCAPNG' && $meta['sections'] === 2, 'format and sections');
        ngCheck($meta['packets'] === 5 && count($meta['interfaces']) === 4, 'packet and interface counts');
        ngCheck($meta['link_types'] === [1,101,147] && $meta['link_type'] === null, 'mixed links');
        ngCheck($meta['interfaces'][0]['byte_order'] === ($order === 'V' ? 'little' : 'big'), 'section endian');
        ngCheck($meta['interfaces'][3]['section'] === 1 && $meta['interfaces'][3]['interface_id'] === 0, 'interface reset');
        ngCheck(array_column($packets,'link') === [1,101,147,1,101], 'per-packet link');
        ngCheck(array_column($packets,'number') === [1,2,3,4,5], 'ordinals');
        ngCheck($packets[0]['offset'] > 28 && $packets[4]['offset'] > $packets[3]['offset'], 'file offsets');
        ngCheck(array_column($packets,'timestamp_ns') === [1000001000,1000000002,-999023438,null,18446744073709551], 'exact normalized timestamps');
        ngCheck($packets[4]['timestamp_ticks'] === ['high'=>4294967295,'low'=>4294967295], 'unsigned raw ticks');
        ngCheck($packets[3]['time'] === null && $packets[3]['timestamp_ticks'] === null, 'untimed SPB');
        ngCheck(array_column($packets,'raw') === [$ether,$ip,'abc',$ether,$ip], 'padding removed');
        ngCheck($meta['untimed_packets'] === 1 && $meta['subnanosecond_packets'] === 2 && $meta['skipped_blocks'] === 1, 'warning counts');
        $summary = (new Analyzer())->analyze($path);
        ngCheck($summary['packets'] === 5 && $summary['bytes'] === 191 && $summary['wire_bytes'] === 199, 'aggregate lengths');
        ngCheck($summary['start_ns'] === -999023438 && $summary['end_ns'] === 18446744073709551, 'timed bounds');
        ngCheck(($summary['protocols']['TCP'] ?? 0) === 4 && ($summary['protocols']['UNSUPPORTED-LINK'] ?? 0) === 1, 'mixed decoding');
        ngCheck(($summary['sources']['192.0.2.1'] ?? 0) === 4, 'synthetic source count');
        ngCheck(count($summary['warnings']) === 4, 'summary warnings');
    });

    $base = ngSHB($order) . ngIDB($order, 1, 8);
    ngFile($base . ngSPB($order, 10, '12345678'), function (string $p): void {
        $s = (new Analyzer())->analyze($p);
        ngCheck($s['packets'] === 1 && $s['bytes'] === 8 && $s['wire_bytes'] === 10, 'SPB snapshot truncation');
        ngCheck($s['start_ns'] === null && $s['end_ns'] === null, 'no fabricated timestamp');
    });
    ngFile(ngSHB($order), function (string $p): void {
        $s = (new Analyzer())->analyze($p);
        ngCheck($s['packets'] === 0 && $s['metadata']['interfaces'] === [], 'empty section');
    });
    ngFile(ngSHB($order) . ngIDB($order, 147, 0, ngOption($order,9,chr(255))) . ngEPB($order,0,0xffffffff,0xffffffff,''), function (string $p): void {
        $s = (new Analyzer())->analyze($p);
        ngCheck($s['start_ns'] === 0 && $s['metadata']['subnanosecond_packets'] === 1, 'binary exponent 127');
    });
    ngFile(ngSHB($order) . ngIDB($order, 147, 0, ngOption($order,9,chr(9))) . ngEPB($order,0,0x7fffffff,0xffffffff,''), function (string $p): void {
        ngCheck((new Analyzer())->analyze($p)['start_ns'] === PHP_INT_MAX, 'maximum signed nanoseconds');
    });

    ngReject(ngIDB($order,1,8), 'initial Section');
    ngReject(ngSHB($order, -1, 2), 'version');
    ngReject(substr(ngSHB($order),0,-1), 'Truncated');
    ngReject(substr(ngSHB($order),0,8) . "BAD!" . substr(ngSHB($order),12), 'byte-order');
    ngReject(ngSHB($order) . ng32($order,1,11) . "xxxx", 'block length');
    ngReject(ngSHB($order) . ng32($order,1,1048580), 'block length');
    ngReject(substr($base,0,-4) . ng32($order,99), 'trailing');
    ngReject(ngSHB($order, 4) . ngIDB($order,1,8), 'boundary');
    ngReject(ngSHB($order, 4), 'incomplete');
    ngReject(ngSHB($order, 4) . ngSHB($other), 'length mismatch');
    ngReject(ngSHB($order) . ngIDB($order,1,16777217), 'snapshot');
    ngReject(ngSHB($order) . ngIDB($order,1,8,ngOption($order,9,'')), 'resolution option');
    ngReject(ngSHB($order) . ngIDB($order,1,8,ngOption($order,14,'x')), 'offset option');
    ngReject(ngSHB($order) . ngIDB($order,1,8,ngOption($order,9,chr(6)).ngOption($order,9,chr(9))), 'Duplicate');
    ngReject(ngSHB($order) . ngIDB($order,1,8,ng16($order,9,8)), 'Truncated PCAPNG option');
    ngReject(ngSHB($order) . ngIDB($order,1,8,ngOption($order,0,'x')), 'end-of-options');
    ngReject($base . ngEPB($order,1,0,1,'abc'), 'Unknown packet interface');
    ngReject($base . ngEPB($order,0,0,1,'abc',2), 'Invalid packet length');
    ngReject($base . ngEPB($order,0,0,1,'123456789'), 'Invalid packet length');
    ngReject($base . ngBlock($order,6,ng32($order,0,0,1,5,5)), 'data length');
    ngReject($base . ngSPB($order,8,'abc'), 'data length');
    ngReject($base . ngBlock($order,2,''), 'Obsolete');
    ngReject($base . ngEPB($order,0,0,1,'abc') . "\0", 'Truncated',1);
    ngReject($base . ngSHB($other) . ngEPB($other,0,0,1,'abc'), 'Unknown packet interface');
    ngReject(ngSHB($order) . ngIDB($order,147,0,ngOption($order,9,chr(9))) . ngEPB($order,0,0x80000000,0,''), 'Timestamp outside');
    ngReject(ngSHB($order) . ngIDB($order,147,0,ngOption($order,14,ng64($order,0x7fffffff,0xffffffff))) . ngEPB($order,0,0,1,''), 'offset outside');
}
ngReject('', 'Missing');
ngReject(ngSHB('V') . str_repeat(ngIDB('V',1,8),1025), 'interface limit');
echo "M03 PCAPNG regression: $checks assertions passed.\n";
