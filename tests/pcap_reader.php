<?php
declare(strict_types=1);

require_once dirname(__DIR__) . '/src/Analyzer.php';

use PcapLookup\Analyzer;
use PcapLookup\PcapReader;

// All bytes are synthetic; no captures from real networks are required.
$checks = 0;

function check(bool $condition, string $label): void
{
    global $checks;
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $label);
    }
    ++$checks;
}

function withCapture(string $bytes, callable $test): void
{
    $path = tempnam(sys_get_temp_dir(), 'pcap-m02-');
    if ($path === false) {
        throw new RuntimeException('Cannot create fixture.');
    }
    try {
        if (file_put_contents($path, $bytes) !== strlen($bytes)) {
            throw new RuntimeException('Cannot write fixture.');
        }
        $test($path);
    } finally {
        unlink($path);
    }
}

function fixtureHeader(bool $big, bool $nano, int $snap = 65535, int $link = 1, int $minor = 4): string
{
    $magic = $nano
        ? ($big ? 'a1b23c4d' : '4d3cb2a1')
        : ($big ? 'a1b2c3d4' : 'd4c3b2a1');
    $u16 = $big ? 'n' : 'v';
    $u32 = $big ? 'N' : 'V';
    return hex2bin($magic) . pack($u16 . $u16, 2, $minor)
        . pack($u32 . '4', 0, 0, $snap, $link);
}

function record(bool $big, int $seconds, int $fraction, int $captured, int $wire, string $data = ''): string
{
    return pack(($big ? 'N' : 'V') . '4', $seconds, $fraction, $captured, $wire) . $data;
}

function reject(string $bytes, string $reason, int $expectedVisits = 0): void
{
    withCapture($bytes, function (string $path) use ($reason, $expectedVisits): void {
        $visits = 0;
        $error = null;
        try {
            (new PcapReader())->read($path, function () use (&$visits): void { ++$visits; });
        } catch (RuntimeException $exception) {
            $error = $exception->getMessage();
        }
        check($error !== null && str_contains($error, $reason), 'reject: ' . $reason);
        check($visits === $expectedVisits, 'only complete permitted records visited');
    });
}

foreach ([false, true] as $big) {
    foreach ([false, true] as $nano) {
        $scale = $nano ? 1000000000 : 1000000;
        $tick = $nano ? 1 : 1000;
        $base = fixtureHeader($big, $nano, 64, 147);
        // Deliberately out of order, with adjacent fractional timestamps.
        $bytes = $base
            . record($big, 4294967295, $scale - 1, 3, 9, 'abc')
            . record($big, 1700000000, 2, 0, 0)
            . record($big, 1700000000, 1, 2, 2, 'xy');

        withCapture($bytes, function (string $path) use ($big, $nano, $scale, $tick): void {
            $packets = [];
            $meta = (new PcapReader())->read($path, function (array $packet) use (&$packets): void {
                $packets[] = $packet;
            });
            check($meta['packets'] === 3, 'record count');
            check($meta['byte_order'] === ($big ? 'big' : 'little'), 'byte order');
            check($meta['resolution'] === ($nano ? 'nanoseconds' : 'microseconds'), 'resolution');
            check($meta['version'] === '2.4' && $meta['snapshot_length'] === 64, 'global fields');
            check($meta['link_type'] === 147, 'link type');
            check(array_column($packets, 'number') === [1, 2, 3], 'ordinals');
            check(array_column($packets, 'offset') === [24, 43, 59], 'record offsets');
            check(array_column($packets, 'seconds') === [4294967295, 1700000000, 1700000000], 'unsigned seconds');
            check(array_column($packets, 'fraction') === [$scale - 1, 2, 1], 'fractions');
            check(array_column($packets, 'timestamp_ns') === [
                4294967296000000000 - $tick, 1700000000000000000 + 2 * $tick,
                1700000000000000000 + $tick,
            ], 'exact integer timestamps');
            check(array_column($packets, 'captured') === [3, 0, 2], 'captured lengths');
            check(array_column($packets, 'wire') === [9, 0, 2], 'wire lengths');
            check(array_column($packets, 'raw') === ['abc', '', 'xy'], 'record boundaries');

            $summary = (new Analyzer())->analyze($path);
            check($summary['packets'] === 3 && $summary['bytes'] === 5 && $summary['wire_bytes'] === 11, 'aggregate totals');
            check($summary['start_ns'] === 1700000000000000000 + $tick, 'out-of-order minimum');
            check($summary['end_ns'] === 4294967296000000000 - $tick, 'out-of-order maximum');
            check(($summary['protocols']['UNSUPPORTED-LINK'] ?? 0) === 3 && count($summary['warnings']) === 1, 'unsupported link totals');
        });
        reject($base . record($big, 1, $scale, 0, 0), 'Invalid timestamp fraction');
        reject($base . record($big, 1, 0, 4, 3), 'Invalid packet length');
        reject($base . record($big, 1, 0, 65, 65), 'Invalid packet length');
        reject($base . record($big, 1, 0, 3, 3, 'ab'), 'Packet data');
        reject($base . record($big, 1, 0, 0, 0) . "\0", 'Packet header', 1);
    }
}

$base = fixtureHeader(false, false);
withCapture($base, function (string $path): void {
    $summary = (new Analyzer())->analyze($path);
    check($summary['packets'] === 0 && $summary['bytes'] === 0, 'valid header-only capture');
    check($summary['start_ns'] === null && $summary['end_ns'] === null, 'empty capture timestamps');
});
withCapture(fixtureHeader(false, false, 65535, 0x24000001), function (string $path): void {
    $meta = (new PcapReader())->read($path, static function (): void {});
    check($meta['link_type'] === 1 && $meta['link_type_word'] === 0x24000001, 'link flags preserved');
});
reject('', 'global header');
reject(substr($base, 0, 23), 'global header');
reject(str_repeat("\0", 24), 'Unsupported capture signature');
reject(hex2bin('0a0d0d0a') . str_repeat("\0", 20), 'Unsupported capture signature');
reject(fixtureHeader(false, false, 65535, 1, 3), 'Unsupported PCAP version');
reject(fixtureHeader(false, false, 0), 'Invalid snapshot length');
reject(fixtureHeader(false, false, PcapReader::MAX_SNAPSHOT_BYTES + 1), 'Invalid snapshot length');
reject(fixtureHeader(false, false, 1000000) . record(false, 1, 0, PcapReader::MAX_PACKET_BYTES + 1, PcapReader::MAX_PACKET_BYTES + 1), 'Invalid packet length');
reject($base . str_repeat(record(false, 1, 0, 0, 0), PcapReader::MAX_PACKETS + 1), 'Packet limit', PcapReader::MAX_PACKETS);

withCapture(fixtureHeader(false, false, PcapReader::MAX_PACKET_BYTES)
    . record(false, 1, 0, PcapReader::MAX_PACKET_BYTES, PcapReader::MAX_PACKET_BYTES, str_repeat('x', PcapReader::MAX_PACKET_BYTES)),
    function (string $path): void {
        $meta = (new PcapReader())->read($path, static function (array $packet): void {
            check(strlen($packet['raw']) === PcapReader::MAX_PACKET_BYTES, 'maximum record size');
        });
        check($meta['packets'] === 1, 'maximum record accepted');
    }
);
echo "M02 classic PCAP regression: $checks assertions passed.\n";
