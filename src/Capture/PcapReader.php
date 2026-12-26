<?php
declare(strict_types=1);

namespace PcapLookup;

use RuntimeException;

/**
 * Streaming classic PCAP 2.4 reader for local files.
 * One packet at a time; no live capture or external services.
 * Credit: Maloy Roy Orko | Web Security Insights
 */
final class PcapReader
{
    public const MAX_PACKETS = 200000;
    public const MAX_PACKET_BYTES = 262144;
    public const MAX_SNAPSHOT_BYTES = 16777216;

    public function read(string $path, callable $visit, ?callable $checkpoint=null): array
    {
        if (PHP_INT_SIZE < 8) {
            throw new RuntimeException('A 64-bit PHP runtime is required.');
        }
        // Never open URL wrappers or other non-regular capture sources.
        if (str_contains($path, '://') || !is_file($path)) {
            throw new RuntimeException('Cannot read local capture.');
        }
        $stream = @fopen($path, 'rb');
        if ($stream === false) {
            throw new RuntimeException('Cannot read local capture.');
        }

        try {
            $global = self::readExact($stream, 24, 'PCAP global header');
            [$order, $resolution, $scale] = match (bin2hex(substr($global, 0, 4))) {
                'd4c3b2a1' => ['little', 'microseconds', 1000000],
                'a1b2c3d4' => ['big', 'microseconds', 1000000],
                '4d3cb2a1' => ['little', 'nanoseconds', 1000000000],
                'a1b23c4d' => ['big', 'nanoseconds', 1000000000],
                default => throw new RuntimeException('Unsupported capture signature; classic PCAP required.'),
            };
            $u32 = $order === 'little' ? 'V' : 'N';
            $u16 = $order === 'little' ? 'v' : 'n';
            $version = unpack($u16 . 'major/' . $u16 . 'minor', substr($global, 4, 4));
            if ($version['major'] !== 2 || $version['minor'] !== 4) {
                throw new RuntimeException('Unsupported PCAP version.');
            }

            // The two legacy reserved fields are ignored. Preserve the full
            // link-type word, including flags, but decode only its low 16 bits.
            $fields = unpack($u32 . 'snap/' . $u32 . 'link', substr($global, 16, 8));
            $snap = $fields['snap'];
            $link = $fields['link'] & 0xffff;
            if ($snap < 1 || $snap > self::MAX_SNAPSHOT_BYTES) {
                throw new RuntimeException('Invalid snapshot length.');
            }

            $count = 0;
            $offset = 24;
            while (true) {
                if ($checkpoint!==null) $checkpoint();
                $header = self::readExact($stream, 16, 'Packet header at byte ' . $offset, true);
                if ($header === null) {
                    break;
                }
                if ($count >= self::MAX_PACKETS) {
                    throw new RuntimeException('Packet limit reached.');
                }
                $record = unpack(
                    $u32 . 'seconds/' . $u32 . 'fraction/' . $u32 . 'captured/' . $u32 . 'wire',
                    $header
                );
                $seconds = $record['seconds'];
                $fraction = $record['fraction'];
                $captured = $record['captured'];
                $wire = $record['wire'];

                if ($fraction >= $scale) {
                    throw new RuntimeException('Invalid timestamp fraction at byte ' . $offset . '.');
                }
                if ($captured > $wire || $captured > $snap || $captured > self::MAX_PACKET_BYTES) {
                    throw new RuntimeException('Invalid packet length at byte ' . $offset . '.');
                }

                $data = self::readExact($stream, $captured, 'Packet data at byte ' . ($offset + 16));
                // Exact integer nanoseconds fit even the maximum uint32 seconds.
                // Avoid floating-point arithmetic when computing exact nanoseconds.
                $timestampNs = $seconds * 1000000000 + $fraction * intdiv(1000000000, $scale);
                ++$count;
                $visit([
                    'number' => $count,
                    'offset' => $offset,
                    'seconds' => $seconds,
                    'fraction' => $fraction,
                    'resolution' => $resolution,
                    'timestamp_ns' => $timestampNs,
                    'time' => $seconds + $fraction / $scale, // legacy display
                    'captured' => $captured,
                    'wire' => $wire,
                    'link' => $link,
                    'raw' => $data,
                ]);
                $offset += 16 + $captured;
            }

            return [
                'packets' => $count,
                'link_type' => $link,
                'link_type_word' => $fields['link'],
                'resolution' => $resolution,
                'byte_order' => $order,
                'version' => '2.4',
                'snapshot_length' => $snap,
            ];
        } finally {
            fclose($stream);
        }
    }

    /**
     * Return null only at a clean record boundary. Partial reads and I/O
     * failures are errors; never silently return a partial capture.
     */
    private static function readExact($stream, int $length, string $label, bool $allowEof = false): ?string
    {
        $bytes = '';
        while (strlen($bytes) < $length) {
            $chunk = fread($stream, $length - strlen($bytes));
            if ($chunk === false) {
                throw new RuntimeException($label . ': read failed.');
            }
            if ($chunk === '') {
                if ($allowEof && $bytes === '' && feof($stream)) {
                    return null;
                }
                throw new RuntimeException($label . ': truncated or unreadable.');
            }
            $bytes .= $chunk;
        }
        return $bytes;
    }
}
