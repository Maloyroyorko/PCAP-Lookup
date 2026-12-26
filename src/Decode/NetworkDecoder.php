<?php
declare(strict_types=1);

namespace PcapLookup\Decode;

/** Bounded network-header analysis; never reassembles fragments or decrypts traffic. */
final class NetworkDecoder
{
    private const MAX_EXTENSIONS = 16;

    public static function decode(string $bytes, array $link): array
    {
        if (!isset($link['network_offset'])) return $link;
        $offset = $link['network_offset'];
        return $link + match ($link['ether_type']) {
            0x0800 => self::ipv4($bytes, $offset),
            0x86dd => self::ipv6($bytes, $offset),
            0x0806 => self::arp($bytes, $offset),
            default => self::failure('OTHER-L2', 'unsupported'),
        };
    }

    private static function ipv4(string $b, int $o): array
    {
        $n = strlen($b);
        if ($n - $o < 20) return self::failure('TRUNCATED', 'truncated');
        if ((ord($b[$o]) >> 4) !== 4) return self::failure('MALFORMED', 'malformed');
        $ihl = (ord($b[$o]) & 15) * 4;
        if ($ihl < 20) return self::failure('MALFORMED', 'malformed');
        if ($n - $o < $ihl) return self::failure('TRUNCATED', 'truncated');
        $total = self::u16($b, $o + 2);
        if ($total < $ihl) return self::failure('MALFORMED', 'malformed');
        $flags = self::u16($b, $o + 6);
        $fragmentOffset = ($flags & 0x1fff) * 8;
        $more = ($flags & 0x2000) !== 0;
        $fragmented = $more || $fragmentOffset !== 0;
        $payloadLength = $total - $ihl;
        if (($flags & 0x8000) !== 0 || ($fragmented && ($flags & 0x4000) !== 0)
            || ($fragmented && $payloadLength === 0) || ($more && $payloadLength % 8 !== 0)
            || $fragmentOffset + $payloadLength > 65535 - 20) {
            return self::failure('MALFORMED', 'malformed');
        }
        $proto = ord($b[$o+9]);
        $result = [
            'ip_version'=>4, 'src'=>inet_ntop(substr($b,$o+12,4)), 'dst'=>inet_ntop(substr($b,$o+16,4)),
            'ip_header_length'=>$ihl, 'ip_total_length'=>$total, 'ip_protocol'=>$proto,
            'fragmented'=>$fragmented, 'fragment_offset_bytes'=>$fragmentOffset, 'more_fragments'=>$more,
            'fragment_id'=>self::u16($b,$o+4), 'decode_status'=>$n < $o+$total ? 'truncated' : 'ok',
        ];
        return self::transport($b, $result, $proto, $o+$ihl, min($n,$o+$total), $o+$total, !$fragmented);
    }

    private static function ipv6(string $b, int $o): array
    {
        $n = strlen($b);
        if ($n - $o < 40) return self::failure('TRUNCATED', 'truncated');
        if ((ord($b[$o]) >> 4) !== 6) return self::failure('MALFORMED', 'malformed');
        $length = self::u16($b,$o+4);
        $next = ord($b[$o+6]);
        $pos = $o+40;
        $declaredEnd = $pos+$length;
        $end = min($n,$declaredEnd);
        $result = [
            'ip_version'=>6, 'src'=>inet_ntop(substr($b,$o+8,16)), 'dst'=>inet_ntop(substr($b,$o+24,16)),
            'ip_header_length'=>40, 'ip_total_length'=>40+$length, 'extensions'=>[],
            'fragmented'=>false, 'fragment_offset_bytes'=>0, 'more_fragments'=>false,
            'decode_status'=>$n < $declaredEnd ? 'truncated' : 'ok',
        ];
        if ($length === 0 && $next === 0) {
            // A Hop-by-Hop jumbogram option would change length semantics; do not guess.
            return array_replace($result, self::failure('IPv6-JUMBO-UNSUPPORTED', 'unsupported'));
        }
        $seenFragment = false;
        while (in_array($next,[0,43,44,51,60],true)) {
            if (count($result['extensions']) >= self::MAX_EXTENSIONS) {
                return array_replace($result,self::failure('IPv6-EXT-LIMIT','limit'));
            }
            if (($next === 0 && $pos !== $o+40) || ($next === 44 && $seenFragment)) {
                return array_replace($result,self::failure('MALFORMED','malformed'));
            }
            $minimum = $next === 44 ? 8 : 2;
            if ($declaredEnd - $pos < $minimum) return array_replace($result,self::failure('MALFORMED','malformed'));
            if ($end - $pos < $minimum) return array_replace($result,self::failure('TRUNCATED','truncated'));
            $following = ord($b[$pos]);
            $size = match ($next) {
                44=>8, 51=>(ord($b[$pos+1])+2)*4, default=>(ord($b[$pos+1])+1)*8,
            };
            if (($next === 51 && $size < 12) || $size > $declaredEnd-$pos) {
                return array_replace($result,self::failure('MALFORMED','malformed'));
            }
            if ($size > $end-$pos) return array_replace($result,self::failure('TRUNCATED','truncated'));
            $result['extensions'][] = $next;
            if ($next === 44) {
                $seenFragment = true;
                $field = self::u16($b,$pos+2);
                $fragmentOffset = $field & 0xfff8;
                $more = ($field & 1) !== 0;
                $result['fragment_offset_bytes'] = $fragmentOffset;
                $result['more_fragments'] = $more;
                $result['fragment_id'] = unpack('N',substr($b,$pos+4,4))[1];
                $result['fragmented'] = $more || $fragmentOffset !== 0;
                $result['atomic_fragment'] = !$result['fragmented'];
                if ($result['fragmented']) {
                    $remaining = $declaredEnd - ($pos+8);
                    if ($remaining === 0 || ($more && $remaining % 8 !== 0)
                        || ($pos - ($o+40)) + $fragmentOffset + $remaining > 65535) {
                        return array_replace($result,self::failure('MALFORMED','malformed'));
                    }
                    $result['ip_header_length'] = $pos + 8 - $o;
                    // Neither first nor later fragments contribute transport ports; no reassembly.
                    return $result + ['protocol'=>'IPv6-FRAGMENT','fragment_next_header'=>$following,'transport_status'=>'fragmented'];
                }
            }
            $pos += $size;
            $next = $following;
        }
        $result['ip_header_length'] = $pos-$o;
        $result['ip_protocol'] = $next;
        if ($next === 50) return $result + ['protocol'=>'ESP'];
        if ($next === 59) return $result + ['protocol'=>'IPv6-NO-NEXT'];
        if (in_array($next,[135,139,140,253,254],true)) {
            return array_replace($result,self::failure('IPv6-EXT-UNSUPPORTED','unsupported'));
        }
        return self::transport($b,$result,$next,$pos,$end,$declaredEnd,true);
    }

    private static function arp(string $b, int $o): array
    {
        $n = strlen($b);
        if ($n-$o < 8) return self::failure('TRUNCATED','truncated');
        $hardware = self::u16($b,$o);
        $protocol = self::u16($b,$o+2);
        $hlen = ord($b[$o+4]);
        $plen = ord($b[$o+5]);
        if ($hlen === 0 || $plen === 0) return self::failure('MALFORMED','malformed');
        if ($n-$o < 8+2*($hlen+$plen)) return self::failure('TRUNCATED','truncated');
        $result = ['protocol'=>'ARP','decode_status'=>'ok','arp_hardware_type'=>$hardware,
            'arp_protocol_type'=>$protocol,'arp_operation'=>self::u16($b,$o+6)];
        if ($hardware === 1 && $protocol === 0x0800 && $hlen === 6 && $plen === 4) {
            $result['arp_sender_mac'] = implode(':',str_split(bin2hex(substr($b,$o+8,6)),2));
            $result['arp_sender_ip'] = inet_ntop(substr($b,$o+14,4));
            $result['arp_target_mac'] = implode(':',str_split(bin2hex(substr($b,$o+18,6)),2));
            $result['arp_target_ip'] = inet_ntop(substr($b,$o+24,4));
        }
        // ARP addresses are not IP packet conversation endpoints.
        return $result;
    }

    private static function transport(string $b, array $result, int $proto, int $pos, int $end, int $declaredEnd, bool $allowTransport): array
    {
        $result['protocol'] = match ($proto) {
            6=>'TCP',17=>'UDP',1=>$result['ip_version']===4?'ICMP':'IP-1',
            58=>$result['ip_version']===6?'ICMPv6':'IP-58', default=>'IP-'.$proto,
        };
        if (!$allowTransport) return $result + ['transport_status'=>'fragmented'];
        return $result + TransportDecoder::decode($b, $result['protocol'], $pos, $end, $declaredEnd);
    }

    private static function failure(string $protocol,string $status): array { return ['protocol'=>$protocol,'decode_status'=>$status]; }
    private static function u16(string $b,int $o): int { return unpack('n',substr($b,$o,2))[1]; }
}
