<?php
declare(strict_types=1);

namespace PcapLookup\Decode;

/** Offline link-header normalization. No payload reconstruction. */
final class LinkDecoder
{
    public const SUPPORTED = [0, 1, 101, 108, 113, 228, 229, 276];
    private const MAX_VLAN_TAGS = 8;

    public static function decode(string $bytes, int $link): array
    {
        $n = strlen($bytes);
        $result = ['link_type'=>$link, 'vlan_tags'=>[]];
        switch ($link) {
            case 1: // Ethernet II (802.3 LLC is not decoded)
                if ($n < 14) return $result + self::failure('TRUNCATED', 'truncated');
                $type = self::u16($bytes, 12);
                $offset = 14;
                $result['destination_mac'] = self::mac(substr($bytes, 0, 6));
                $result['source_mac'] = self::mac(substr($bytes, 6, 6));
                break;
            case 113: // Linux cooked capture v1
                if ($n < 16) return $result + self::failure('TRUNCATED', 'truncated');
                $type = self::u16($bytes, 14);
                $offset = 16;
                $result['cooked_packet_type'] = self::u16($bytes, 0);
                $result['cooked_hardware_type'] = self::u16($bytes, 2);
                break;
            case 276: // Linux cooked capture v2
                if ($n < 20) return $result + self::failure('TRUNCATED', 'truncated');
                $type = self::u16($bytes, 0);
                $offset = 20;
                $result['interface_index'] = unpack('N', substr($bytes, 4, 4))[1];
                $result['cooked_hardware_type'] = self::u16($bytes, 8);
                $result['cooked_packet_type'] = ord($bytes[10]);
                break;
            case 0: // LINKTYPE_NULL: family encoded in originating host byte order
            case 108: // LINKTYPE_LOOP: family in network byte order
                if ($n < 4) return $result + self::failure('TRUNCATED', 'truncated');
                $families = [2=>0x0800, 10=>0x86dd, 24=>0x86dd, 28=>0x86dd, 30=>0x86dd];
                $big = unpack('N', substr($bytes, 0, 4))[1];
                $little = unpack('V', substr($bytes, 0, 4))[1];
                $family = isset($families[$big]) ? $big : ($link === 0 ? $little : $big);
                if (!isset($families[$family])) return $result + self::failure('OTHER-L2', 'unsupported');
                $type = $families[$family];
                $offset = 4;
                $result['loopback_family'] = $family;
                break;
            case 101: // LINKTYPE_RAW
                if ($n < 1) return $result + self::failure('TRUNCATED', 'truncated');
                $type = match (ord($bytes[0]) >> 4) {4=>0x0800, 6=>0x86dd, default=>0};
                if ($type === 0) return $result + self::failure('MALFORMED', 'malformed');
                $offset = 0;
                break;
            case 228: // LINKTYPE_IPV4
            case 229: // LINKTYPE_IPV6
                $type = $link === 228 ? 0x0800 : 0x86dd;
                $offset = 0;
                break;
            default:
                return $result + self::failure('UNSUPPORTED-LINK', 'unsupported');
        }
        while (in_array($type, [0x8100, 0x88a8, 0x9100], true)) {
            if (count($result['vlan_tags']) >= self::MAX_VLAN_TAGS) {
                return $result + self::failure('VLAN-LIMIT', 'limit');
            }
            if ($n - $offset < 4) return $result + self::failure('TRUNCATED', 'truncated');
            $tci = self::u16($bytes, $offset);
            $result['vlan_tags'][] = ['tpid'=>$type, 'id'=>$tci & 0xfff, 'pcp'=>($tci >> 13) & 7, 'dei'=>($tci >> 12) & 1];
            $type = self::u16($bytes, $offset + 2);
            $offset += 4;
        }
        return $result + ['ether_type'=>$type, 'network_offset'=>$offset];
    }

    private static function failure(string $protocol, string $status): array
    {
        return ['protocol'=>$protocol, 'decode_status'=>$status];
    }
    private static function u16(string $bytes, int $offset): int { return unpack('n', substr($bytes, $offset, 2))[1]; }
    private static function mac(string $bytes): string { return implode(':', str_split(bin2hex($bytes), 2)); }
}
