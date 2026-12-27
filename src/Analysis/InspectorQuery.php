<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use InvalidArgumentException;

/** Exact-match, bidirectional endpoint filters; no regex or free-form expressions. */
final class InspectorQuery
{
    public const PAGE_SIZE = 50;
    public const MAX_PAGE = 4000;

    private function __construct(public readonly array $fields, public readonly int $page) {}

    public static function fromInput(array $input): self
    {
        $fields = [];
        foreach (['ip_a','port_a','ip_b','port_b','protocol','scope','page'] as $field) {
            $value = array_key_exists('inspect_'.$field,$input) ? $input['inspect_'.$field] : '';
            if (!is_string($value) || strlen($value)>64 || preg_match('/[\x00-\x1f\x7f]/',$value)===1) throw new InvalidArgumentException('Invalid inspector filter.');
            $fields[$field] = trim($value);
        }
        foreach (['ip_a','ip_b'] as $field) {
            if ($fields[$field] === '') continue;
            $packed = @inet_pton($fields[$field]);
            if ($packed === false) throw new InvalidArgumentException('Invalid numeric IP address.');
            $fields[$field] = inet_ntop($packed);
        }
        foreach (['port_a','port_b'] as $field) {
            if ($fields[$field] === '') continue;
            if (!ctype_digit($fields[$field]) || strlen($fields[$field])>5 || (int)$fields[$field]>65535) {
                throw new InvalidArgumentException('Invalid port.');
            }
            $fields[$field] = (string)(int)$fields[$field];
        }
        if ($fields['protocol'] !== '' && preg_match('/\A[A-Za-z0-9-]{1,40}\z/D',$fields['protocol']) !== 1) {
            throw new InvalidArgumentException('Invalid protocol category.');
        }
        $fields['protocol'] = strtoupper($fields['protocol']);
        if ($fields['scope'] === '') $fields['scope'] = 'any';
        if (!in_array($fields['scope'],['any','ports','ip-only'],true)) throw new InvalidArgumentException('Invalid port scope.');
        if ($fields['scope'] === 'ip-only' && ($fields['port_a']!=='' || $fields['port_b']!=='')) {
            throw new InvalidArgumentException('IP-only scope cannot include ports.');
        }
        $page = $fields['page']==='' ? '1' : $fields['page'];
        if (!ctype_digit($page) || strlen($page)>4 || (int)$page<1 || (int)$page>self::MAX_PAGE) {
            throw new InvalidArgumentException('Invalid page.');
        }
        $fields['page'] = (string)(int)$page;
        return new self($fields,(int)$page);
    }

    /** Use only validated observed endpoints; no ARP addresses or inferred ports. */
    public static function endpoints(array $decoded): array
    {
        $src = $dst = null;
        if (($decoded['decode_status']??'malformed') !== 'malformed' && isset($decoded['src'],$decoded['dst'])) {
            $a = @inet_pton($decoded['src']);
            $b = @inet_pton($decoded['dst']);
            if ($a!==false && $b!==false && strlen($a)===strlen($b)) {
                $src = inet_ntop($a); $dst = inet_ntop($b);
            }
        }
        $validPorts = $src!==null && in_array($decoded['protocol'],['TCP','UDP'],true)
            && ($decoded['transport_header_valid']??false) === true && !($decoded['fragmented']??false)
            && isset($decoded['sport'],$decoded['dport'])
            && is_int($decoded['sport']) && is_int($decoded['dport'])
            && $decoded['sport']>=0 && $decoded['sport']<=65535
            && $decoded['dport']>=0 && $decoded['dport']<=65535;
        return [$src,$dst,$validPorts?$decoded['sport']:null,$validPorts?$decoded['dport']:null];
    }

    public function matches(string $protocol, array $endpoints): bool
    {
        [$src,$dst,$sport,$dport] = $endpoints;
        $f = $this->fields;
        if ($f['protocol']!=='' && strtoupper($protocol)!==$f['protocol']) return false;
        if ($f['scope']==='ports' && $sport===null) return false;
        if ($f['scope']==='ip-only' && ($src===null || $sport!==null)) return false;
        return $this->side('a',$src,$sport) && $this->side('b',$dst,$dport)
            || $this->side('a',$dst,$dport) && $this->side('b',$src,$sport);
    }

    private function side(string $which, ?string $ip, ?int $port): bool
    {
        $f = $this->fields;
        return ($f['ip_'.$which]==='' || $f['ip_'.$which]===$ip)
            && ($f['port_'.$which]==='' || ($port!==null && (int)$f['port_'.$which]===$port));
    }
}
