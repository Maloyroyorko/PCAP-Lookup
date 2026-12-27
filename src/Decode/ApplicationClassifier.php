<?php
declare(strict_types=1);

namespace PcapLookup\Decode;

/**
 * Packet-local application signatures, not session or service identification.
 * Only fixed labels leave this decoder. No names, URLs, headers or payloads.
 */
final class ApplicationClassifier
{
    public const MAX_BODY = 16384;
    private const MAX_DNS_RECORDS = 128;

    public static function classify(string $bytes, int $start, array $transport): array
    {
        $protocol = $transport['transport_protocol'] ?? '';
        if (!in_array($protocol, ['TCP', 'UDP'], true) || !($transport['transport_header_valid'] ?? false)) {
            return self::result('not_applicable');
        }
        $length = $transport['transport_captured_body_bytes'];
        $hint = self::portHint($protocol, $transport['sport'], $transport['dport']);
        if ($transport['transport_status'] !== 'ok' || $length < 1 || $length > self::MAX_BODY
            || $start < 0 || $start > strlen($bytes) || $length > strlen($bytes) - $start) {
            return self::fallback($hint);
        }
        $body = substr($bytes, $start, $length);
        // DNS envelope checks are restricted to the conventional DNS port.
        if ($transport['sport'] === 53 || $transport['dport'] === 53) {
            $dns = $body;
            if ($protocol === 'TCP') {
                $dns = $length >= 2 && self::u16($body, 0) === $length - 2 ? substr($body, 2) : '';
            }
            $kind = self::dns($dns);
            if ($kind !== null) return self::result('observed_signature', 'DNS', $kind);
        }
        if ($protocol === 'TCP') {
            $kind = self::http($body);
            if ($kind !== null) return self::result('observed_signature', 'HTTP/1', $kind);
            if (self::tlsHello($body)) return self::result('observed_signature', 'TLS', 'ClientHello');
        }
        return self::fallback($hint);
    }

    private static function result(string $basis, string $name = 'Unclassified', ?string $kind = null): array
    {
        return ['application_basis'=>$basis, 'application_protocol'=>$name, 'application_kind'=>$kind];
    }

    private static function fallback(?string $hint): array
    {
        return $hint === null ? self::result('unknown') : self::result('port_hint', $hint);
    }

    private static function portHint(string $transport, int $source, int $destination): ?string
    {
        $map = $transport === 'TCP'
            ? [53=>'DNS', 80=>'HTTP/1', 8080=>'HTTP/1', 443=>'TLS']
            : [53=>'DNS', 443=>'QUIC/HTTPS'];
        $a = $map[$source] ?? null;
        $b = $map[$destination] ?? null;
        if ($a !== null && $b !== null && $a !== $b) return 'Ambiguous';
        return $a ?? $b;
    }

    // Validate the message envelope and record lengths, not name semantics or RDATA.
    private static function dns(string $b): ?string
    {
        $n = strlen($b);
        if ($n < 12) return null;
        $flags = self::u16($b, 2);
        if (($flags & 0x7800) !== 0 || ($flags & 0x0040) !== 0) return null;
        $questions = self::u16($b, 4);
        $records = self::u16($b, 6) + self::u16($b, 8) + self::u16($b, 10);
        if ($questions + $records < 1 || $questions + $records > self::MAX_DNS_RECORDS) return null;
        $p = 12;
        for ($i = 0; $i < $questions + $records; ++$i) {
            if (!self::skipDnsName($b, $p, $n)) return null;
            $fixed = $i < $questions ? 4 : 10;
            if ($n - $p < $fixed) return null;
            $size = $fixed === 10 ? self::u16($b, $p + 8) : 0;
            $p += $fixed;
            if ($size > $n - $p) return null;
            $p += $size;
        }
        return $p === $n ? (($flags & 0x8000) !== 0 ? 'Response' : 'Query') : null;
    }

    private static function skipDnsName(string $b, int &$p, int $n): bool
    {
        $start = $p;
        while ($p < $n && $p - $start < 255) {
            $size = ord($b[$p++]);
            if ($size === 0) return true;
            if (($size & 0xc0) === 0xc0) {
                if ($p >= $n || $p - $start >= 255) return false;
                $ref = (($size & 0x3f) << 8) | ord($b[$p++]);
                // Never follow a compression pointer or emit the referenced name.
                return $ref >= 12 && $ref < $p - 2;
            }
            if ($size > 63 || $size > $n - $p || $p + $size - $start >= 255) return false;
            $p += $size;
        }
        return false;
    }

    private static function http(string $b): ?string
    {
        $lineEnd = strpos($b, "\r\n");
        if ($lineEnd === false || $lineEnd > 2048 || strpos($b, "\r\n\r\n") === false) return null;
        $line = substr($b, 0, $lineEnd);
        if (preg_match('~\A(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) [\x21-\x7e]+ HTTP/1\.[01]\z~D', $line) === 1) return 'Request';
        if (preg_match('~\AHTTP/1\.[01] [1-5][0-9]{2}(?: [\x20-\x7e]*)?\z~D', $line) === 1) return 'Response';
        return null;
    }

    // Complete first TLS record and ClientHello length envelope; no extension contents.
    private static function tlsHello(string $b): bool
    {
        $n = strlen($b);
        if ($n < 9 || ord($b[0]) !== 22 || ord($b[1]) !== 3 || ord($b[2]) > 3 || ord($b[5]) !== 1) return false;
        $record = self::u16($b, 3);
        $hello = (ord($b[6]) << 16) | (ord($b[7]) << 8) | ord($b[8]);
        if ($record > $n - 5 || $hello !== $record - 4 || $hello < 41) return false;
        $end = 9 + $hello;
        if (ord($b[9]) !== 3 || ord($b[10]) > 3) return false;
        $p = 43; // legacy version + random
        $session = ord($b[$p++]);
        if ($session > 32 || $session > $end - $p) return false;
        $p += $session;
        if ($end - $p < 2) return false;
        $ciphers = self::u16($b, $p); $p += 2;
        if ($ciphers < 2 || $ciphers % 2 !== 0 || $ciphers > $end - $p) return false;
        $p += $ciphers;
        if ($p >= $end) return false;
        $compression = ord($b[$p++]);
        if ($compression < 1 || $compression > $end - $p) return false;
        $p += $compression;
        if ($p === $end) return true;
        if ($end - $p < 2 || self::u16($b, $p) !== $end - $p - 2) return false;
        $p += 2;
        $count = 0;
        while ($p < $end) {
            if (++$count > 128 || $end - $p < 4) return false;
            $size = self::u16($b, $p + 2); $p += 4;
            if ($size > $end - $p) return false;
            $p += $size;
        }
        return true;
    }

    private static function u16(string $b, int $p): int
    {
        return (ord($b[$p]) << 8) | ord($b[$p + 1]);
    }
}
