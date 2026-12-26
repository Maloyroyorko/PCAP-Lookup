<?php
declare(strict_types=1);

namespace PcapLookup;

use RuntimeException;

/** Bounded, offline PCAPNG 1.0 container reader. */
final class PcapngReader
{
    private const MAX_BLOCK_BYTES = 1048576;
    private const MAX_BLOCKS = 300000;
    private const MAX_INTERFACES = 1024;
    private const MAX_SECTIONS = 1024;

    public function read(string $path, callable $visit, ?callable $checkpoint=null): array
    {
        if (PHP_INT_SIZE < 8 || str_contains($path, '://') || !is_file($path)) {
            throw new RuntimeException('A regular local file and 64-bit PHP are required.');
        }
        $fp = @fopen($path, 'rb');
        if ($fp === false) {
            throw new RuntimeException('Cannot read capture.');
        }
        $section = -1;
        $order = '';
        $interfaces = [];
        $allInterfaces = [];
        $linkTypes = [];
        $counts = ['packets'=>0, 'untimed_packets'=>0, 'subnanosecond_packets'=>0, 'skipped_blocks'=>0];
        $offset = 0;
        $blocks = 0;
        $sectionEnd = null;
        try {
            while (($head = self::readExact($fp, 8, true)) !== null) {
                if ($checkpoint!==null) $checkpoint();
                if (++$blocks > self::MAX_BLOCKS) {
                    throw new RuntimeException('PCAPNG block limit reached.');
                }
                $isSection = substr($head, 0, 4) === "\x0a\x0d\x0d\x0a";
                $prefix = '';
                if ($isSection) {
                    if ($sectionEnd !== null && $offset !== $sectionEnd) {
                        throw new RuntimeException('Section length mismatch.');
                    }
                    $prefix = self::readExact($fp, 4);
                    $order = match (bin2hex($prefix)) {
                        '4d3c2b1a' => 'V',
                        '1a2b3c4d' => 'N',
                        default => throw new RuntimeException('Invalid section byte-order magic.'),
                    };
                } elseif ($section < 0) {
                    throw new RuntimeException('Missing initial Section Header Block.');
                }
                $length = self::u32($head, 4, $order);
                $type = self::u32($head, 0, $order);
                if ($length < ($isSection ? 28 : 12) || $length % 4 !== 0 || $length > self::MAX_BLOCK_BYTES) {
                    throw new RuntimeException('Invalid or excessive PCAPNG block length.');
                }
                if (!$isSection && $sectionEnd !== null && $offset + $length > $sectionEnd) {
                    throw new RuntimeException('Block crosses declared section boundary.');
                }
                $tail = self::readExact($fp, $length - 8 - strlen($prefix));
                if (self::u32($tail, strlen($tail) - 4, $order) !== $length) {
                    throw new RuntimeException('Mismatched PCAPNG trailing block length.');
                }
                $body = $prefix . substr($tail, 0, -4);
                if ($isSection) {
                    if (++$section >= self::MAX_SECTIONS) {
                        throw new RuntimeException('PCAPNG section limit reached.');
                    }
                    if (self::u16($body, 4, $order) !== 1 || self::u16($body, 6, $order) !== 0) {
                        throw new RuntimeException('Unsupported PCAPNG version.');
                    }
                    [$hi, $lo] = self::words($body, 8, $order);
                    $size = self::signed64($hi, $lo);
                    if ($size < -1 || ($size >= 0 && ($size % 4 !== 0 || $size > PHP_INT_MAX - $offset - $length))) {
                        throw new RuntimeException('Invalid section length.');
                    }
                    $sectionEnd = $size === -1 ? null : $offset + $length + $size;
                    self::options(substr($body, 16), $order);
                    $interfaces = [];
                } elseif ($type === 1) {
                    if (strlen($body) < 8 || count($allInterfaces) >= self::MAX_INTERFACES) {
                        throw new RuntimeException('Invalid interface block or interface limit reached.');
                    }
                    $link = self::u16($body, 0, $order);
                    $snap = self::u32($body, 4, $order);
                    if ($snap > PcapReader::MAX_SNAPSHOT_BYTES) {
                        throw new RuntimeException('Interface snapshot limit reached.');
                    }
                    $resolution = 6;
                    $timeOffset = 0;
                    $seen = [];
                    self::options(substr($body, 8), $order, function (int $code, string $value) use (&$resolution, &$timeOffset, &$seen, $order): void {
                        if ($code !== 9 && $code !== 14) return;
                        if (isset($seen[$code])) throw new RuntimeException('Duplicate timestamp option.');
                        $seen[$code] = true;
                        if ($code === 9) {
                            if (strlen($value) !== 1) throw new RuntimeException('Invalid timestamp resolution option.');
                            $resolution = ord($value);
                        } else {
                            if (strlen($value) !== 8) throw new RuntimeException('Invalid timestamp offset option.');
                            [$hi, $lo] = self::words($value, 0, $order);
                            $timeOffset = self::signed64($hi, $lo);
                        }
                    });
                    $interface = [
                        'section'=>$section, 'interface_id'=>count($interfaces), 'link_type'=>$link,
                        'snapshot_length'=>$snap, 'ts_base'=>($resolution & 128) ? 2 : 10,
                        'ts_exponent'=>$resolution & 127, 'ts_offset_seconds'=>$timeOffset,
                        'byte_order'=>$order === 'V' ? 'little' : 'big',
                    ];
                    $interfaces[] = $interface;
                    $allInterfaces[] = $interface;
                    $linkTypes[$link] = true;
                } elseif ($type === 6 || $type === 3) {
                    if ($counts['packets'] >= PcapReader::MAX_PACKETS) {
                        throw new RuntimeException('Packet limit reached.');
                    }
                    $enhanced = $type === 6;
                    if (strlen($body) < ($enhanced ? 20 : 4)) {
                        throw new RuntimeException('Truncated packet block.');
                    }
                    $id = $enhanced ? self::u32($body, 0, $order) : 0;
                    if (!isset($interfaces[$id])) {
                        throw new RuntimeException('Unknown packet interface.');
                    }
                    $interface = $interfaces[$id];
                    $snap = $interface['snapshot_length'];
                    $wire = self::u32($body, $enhanced ? 16 : 0, $order);
                    $captured = $enhanced ? self::u32($body, 12, $order) : ($snap === 0 ? $wire : min($wire, $snap));
                    if ($captured > $wire || ($snap !== 0 && $captured > $snap) || $captured > PcapReader::MAX_PACKET_BYTES) {
                        throw new RuntimeException('Invalid packet length.');
                    }
                    $dataStart = $enhanced ? 20 : 4;
                    $paddedEnd = $dataStart + self::padded($captured);
                    if ($paddedEnd > strlen($body) || (!$enhanced && $paddedEnd !== strlen($body))) {
                        throw new RuntimeException('Invalid packet block data length.');
                    }
                    $ns = null;
                    $ticks = null;
                    if ($enhanced) {
                        self::options(substr($body, $paddedEnd), $order);
                        $hi = self::u32($body, 4, $order);
                        $lo = self::u32($body, 8, $order);
                        $ticks = ['high'=>$hi, 'low'=>$lo];
                        [$ns, $rounded] = self::timestamp($hi, $lo, $interface);
                        if ($rounded) ++$counts['subnanosecond_packets'];
                    } else {
                        ++$counts['untimed_packets'];
                    }
                    ++$counts['packets'];
                    $visit([
                        'number'=>$counts['packets'], 'offset'=>$offset,
                        'section'=>$section, 'interface_id'=>$id,
                        'timestamp_ns'=>$ns, 'time'=>$ns === null ? null : $ns / 1000000000,
                        'timestamp_ticks'=>$ticks, 'ts_base'=>$interface['ts_base'],
                        'ts_exponent'=>$interface['ts_exponent'], 'ts_offset_seconds'=>$interface['ts_offset_seconds'],
                        'captured'=>$captured, 'wire'=>$wire, 'link'=>$interface['link_type'],
                        'raw'=>substr($body, $dataStart, $captured),
                    ]);
                } elseif ($type === 2) {
                    // Obsolete Packet Blocks carry traffic; silent skipping would falsify totals.
                    throw new RuntimeException('Obsolete PCAPNG Packet Block is not supported.');
                } elseif ($type === 10) {
                    // Decryption Secrets Blocks are not interpreted or retained.
                    ++$counts['skipped_blocks'];
                } else {
                    // Other blocks are framed and bounded, not interpreted.
                    ++$counts['skipped_blocks'];
                }
                $offset += $length;
            }
            if ($section < 0 || ($sectionEnd !== null && $offset !== $sectionEnd)) {
                throw new RuntimeException('Missing or incomplete PCAPNG section.');
            }
            $links = array_keys($linkTypes);
            sort($links, SORT_NUMERIC);
            return $counts + [
                'format'=>'PCAPNG', 'version'=>'1.0', 'sections'=>$section + 1,
                'interfaces'=>$allInterfaces, 'link_types'=>$links,
                'link_type'=>count($links) === 1 ? $links[0] : null,
                'resolution'=>'interface-specific',
            ];
        } finally {
            fclose($fp);
        }
    }

    /** Convert unsigned 64-bit ticks to nanoseconds without floating-point rounding. */
    private static function timestamp(int $hi, int $lo, array $interface): array
    {
        $exponent = $interface['ts_exponent'];
        $rounded = false;
        if ($interface['ts_base'] === 10) {
            // sprintf preserves the unsigned representation of the original 64 bits.
            $digits = sprintf('%u', ($hi << 32) | $lo);
            if ($exponent <= 9) {
                $digits .= str_repeat('0', 9 - $exponent);
            } else {
                $drop = $exponent - 9;
                $discarded = $drop >= strlen($digits) ? $digits : substr($digits, -$drop);
                $rounded = trim($discarded, '0') !== '';
                $digits = $drop >= strlen($digits) ? '0' : substr($digits, 0, -$drop);
            }
            $digits = ltrim($digits, '0') ?: '0';
            $max = (string) PHP_INT_MAX;
            if (strlen($digits) > strlen($max) || (strlen($digits) === strlen($max) && strcmp($digits, $max) > 0)) {
                throw new RuntimeException('Timestamp outside supported nanosecond range.');
            }
            $ns = (int) $digits;
        } else {
            // Multiply into three 32-bit limbs; each intermediate fits signed 64 bits.
            $a = $lo * 1000000000;
            $b = $hi * 1000000000 + ($a >> 32);
            $limbs = [$a & 0xffffffff, $b & 0xffffffff, $b >> 32];
            $whole = intdiv($exponent, 32);
            $bits = $exponent % 32;
            for ($i = 0; $i < min($whole, 3); ++$i) $rounded = $rounded || $limbs[$i] !== 0;
            if ($whole >= 3) {
                $limbs = [0,0,0];
            } else {
                $limbs = array_pad(array_slice($limbs, $whole), 3, 0);
                if ($bits !== 0) {
                    $mask = (1 << $bits) - 1;
                    $rounded = $rounded || ($limbs[0] & $mask) !== 0;
                    $limbs = [
                        ($limbs[0] >> $bits) | (($limbs[1] & $mask) << (32 - $bits)),
                        ($limbs[1] >> $bits) | (($limbs[2] & $mask) << (32 - $bits)),
                        $limbs[2] >> $bits,
                    ];
                }
            }
            if ($limbs[2] !== 0 || $limbs[1] > 0x7fffffff) {
                throw new RuntimeException('Timestamp outside supported nanosecond range.');
            }
            $ns = ($limbs[1] << 32) | $limbs[0];
        }
        $offset = $interface['ts_offset_seconds'];
        if ($offset < -9223372036 || $offset > 9223372036) {
            throw new RuntimeException('Timestamp offset outside supported nanosecond range.');
        }
        $delta = $offset * 1000000000;
        if ($delta > 0 && $ns > PHP_INT_MAX - $delta) {
            throw new RuntimeException('Timestamp outside supported nanosecond range.');
        }
        return [$ns + $delta, $rounded];
    }

    private static function options(string $bytes, string $order, ?callable $visit = null): void
    {
        $pos = 0;
        $size = strlen($bytes);
        while ($pos < $size) {
            if ($size - $pos < 4) throw new RuntimeException('Truncated PCAPNG option header.');
            $code = self::u16($bytes, $pos, $order);
            $length = self::u16($bytes, $pos + 2, $order);
            $pos += 4;
            if ($code === 0) {
                if ($length !== 0 || $pos !== $size) throw new RuntimeException('Invalid end-of-options.');
                return;
            }
            if (self::padded($length) > $size - $pos) throw new RuntimeException('Truncated PCAPNG option.');
            if ($visit !== null) $visit($code, substr($bytes, $pos, $length));
            $pos += self::padded($length);
        }
    }

    private static function padded(int $size): int { return ($size + 3) & ~3; }
    private static function u32(string $bytes, int $pos, string $order): int { return unpack($order, substr($bytes, $pos, 4))[1]; }
    private static function u16(string $bytes, int $pos, string $order): int { return unpack($order === 'V' ? 'v' : 'n', substr($bytes, $pos, 2))[1]; }
    private static function words(string $bytes, int $pos, string $order): array
    {
        $a = self::u32($bytes, $pos, $order);
        $b = self::u32($bytes, $pos + 4, $order);
        return $order === 'V' ? [$b, $a] : [$a, $b];
    }
    private static function signed64(int $hi, int $lo): int { return ($hi << 32) | $lo; }

    private static function readExact($fp, int $length, bool $allowEof = false): ?string
    {
        $bytes = '';
        while (strlen($bytes) < $length) {
            $chunk = fread($fp, $length - strlen($bytes));
            if ($chunk === false) throw new RuntimeException('PCAPNG read failed.');
            if ($chunk === '') {
                if ($allowEof && $bytes === '' && feof($fp)) return null;
                throw new RuntimeException('Truncated PCAPNG block.');
            }
            $bytes .= $chunk;
        }
        return $bytes;
    }
}
