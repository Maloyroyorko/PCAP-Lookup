<?php
declare(strict_types=1);

namespace PcapLookup\Decode;

require_once __DIR__ . '/ApplicationClassifier.php';

/** Passive, bounded transport-header decoder. Payload bytes are never returned. */
final class TransportDecoder
{
    public const TCP_FLAGS = [
        0x100=>'AE/NS', 0x80=>'CWR', 0x40=>'ECE', 0x20=>'URG',
        0x10=>'ACK', 0x08=>'PSH', 0x04=>'RST', 0x02=>'SYN', 0x01=>'FIN',
    ];

    public static function decode(string $bytes, string $protocol, int $start, int $capturedEnd, int $declaredEnd): array
    {
        if ($start < 0 || $capturedEnd < $start || $declaredEnd < $capturedEnd || $capturedEnd > strlen($bytes)) {
            return self::failure($protocol, 'malformed');
        }
        $captured = $capturedEnd - $start;
        $declared = $declaredEnd - $start;
        $decoded = match ($protocol) {
            'TCP' => self::tcp($bytes, $start, $captured, $declared),
            'UDP' => self::udp($bytes, $start, $captured, $declared),
            'ICMP', 'ICMPv6' => self::icmp($bytes, $protocol, $start, $captured, $declared),
            default => ['transport_status'=>'not_applicable'],
        };
        if (($decoded['transport_header_valid'] ?? false) && in_array($protocol, ['TCP','UDP'], true)) {
            $decoded += ApplicationClassifier::classify($bytes, $start + $decoded['transport_header_length'], $decoded);
        }
        return $decoded;
    }

    private static function tcp(string $b, int $o, int $cap, int $declared): array
    {
        if ($declared < 20) return self::failure('TCP','malformed');
        if ($cap < 20) return self::failure('TCP','truncated_header');
        $size = (ord($b[$o+12]) >> 4) * 4;
        if ($size < 20 || $size > $declared) return self::failure('TCP','malformed');
        if ($size > $cap) return self::failure('TCP','truncated_header');
        // Validate the option envelope only. Never expose option contents.
        $pos = $o+20;
        while ($pos < $o+$size) {
            $kind = ord($b[$pos]);
            if ($kind === 0) break; // EOL, remaining bytes are padding
            if ($kind === 1) { ++$pos; continue; }
            if ($o+$size-$pos < 2) return self::failure('TCP','malformed');
            $length = ord($b[$pos+1]);
            if ($length < 2 || $length > $o+$size-$pos) return self::failure('TCP','malformed');
            $pos += $length;
        }
        $flags = ((ord($b[$o+12]) & 1) << 8) | ord($b[$o+13]);
        $names = [];
        foreach (self::TCP_FLAGS as $mask=>$name) {
            if (($flags & $mask) !== 0) $names[] = $name;
        }
        return self::lengths('TCP',$size,$cap,$declared) + [
            'sport'=>self::u16($b,$o), 'dport'=>self::u16($b,$o+2),
            'tcp_flags'=>$names, 'tcp_flags_mask'=>$flags,
            'tcp_window'=>self::u16($b,$o+14),
            'tcp_sequence'=>self::u32($b,$o+4), 'tcp_acknowledgment'=>self::u32($b,$o+8),
        ];
    }

    private static function udp(string $b, int $o, int $cap, int $declared): array
    {
        if ($declared < 8) return self::failure('UDP','malformed');
        if ($cap < 8) return self::failure('UDP','truncated_header');
        $length = self::u16($b,$o+4);
        // Zero length is meaningful only for IPv6 jumbograms, unsupported upstream.
        if ($length < 8 || $length > $declared) return self::failure('UDP','malformed');
        return self::lengths('UDP',8,min($cap,$length),$length) + [
            'sport'=>self::u16($b,$o), 'dport'=>self::u16($b,$o+2),
            'udp_length'=>$length, 'udp_trailing_ip_bytes'=>$declared-$length,
        ];
    }

    private static function icmp(string $b, string $protocol, int $o, int $cap, int $declared): array
    {
        if ($declared < 4) return self::failure($protocol,'malformed');
        if ($cap < 4) return self::failure($protocol,'truncated_header');
        $type = ord($b[$o]);
        $code = ord($b[$o+1]);
        $v6 = $protocol === 'ICMPv6';
        $echo = $v6 ? in_array($type,[128,129],true) : in_array($type,[0,8],true);
        // Common error and echo formats have an additional four-byte fixed field.
        // Other types expose only the common four-byte header; no inner-packet decoding.
        $fixed = $echo || ($v6 ? in_array($type,[1,2,3,4],true) : in_array($type,[3,4,5,11,12],true)) ? 8 : 4;
        if ($declared < $fixed) return self::failure($protocol,'malformed');
        if ($cap < $fixed) return self::failure($protocol,'truncated_header');
        $out = self::lengths($protocol,$fixed,$cap,$declared) + [
            'icmp_type'=>$type, 'icmp_code'=>$code,
        ];
        if ($echo) {
            $out['icmp_echo_identifier'] = self::u16($b,$o+4);
            $out['icmp_echo_sequence'] = self::u16($b,$o+6);
        }
        return $out;
    }

    private static function lengths(string $protocol, int $header, int $cap, int $declared): array
    {
        return [
            'transport_protocol'=>$protocol,
            'transport_status'=>$cap < $declared ? 'truncated_body' : 'ok',
            'transport_header_valid'=>true,
            'transport_header_length'=>$header,
            'transport_declared_length'=>$declared, 'transport_captured_length'=>$cap,
            'transport_declared_body_bytes'=>$declared-$header,
            'transport_captured_body_bytes'=>$cap-$header,
        ];
    }

    private static function failure(string $protocol, string $status): array
    {
        return ['transport_protocol'=>$protocol,'transport_status'=>$status,'transport_header_valid'=>false];
    }
    private static function u16(string $b,int $o): int { return unpack('n',substr($b,$o,2))[1]; }
    private static function u32(string $b,int $o): int { return unpack('N',substr($b,$o,4))[1]; }
}
