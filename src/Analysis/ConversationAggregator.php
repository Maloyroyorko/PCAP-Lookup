<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use RuntimeException;

require_once __DIR__.'/ProcessingOptions.php';
require_once __DIR__.'/AggregateStore.php';

/** Capture-local observed IP pairs and endpoint groups; not inferred sessions. */
final class ConversationAggregator
{
    private array $hosts = [];
    private array $pairs = [];
    private array $flows = [];
    private array $totals = ['packets'=>0,'bytes'=>0,'wire_bytes'=>0];

    private readonly AggregateStore $store;

    public function __construct(private readonly int $limit = 10000, ?AggregateStore $store = null)
    {
        if ($limit < 1 || $limit > 10000) throw new RuntimeException('Invalid conversation group limit.');
        $this->store=$store??new MemoryAggregateStore();
    }

    public function close(): void { $this->store->close(); }

    /** Consume decoded header observations and capture-record metadata; no payload access. */
    public function observe(array $d, int $captured, int $wire, ?int $timestampNs): void
    {
        if (!isset($d['src'],$d['dst']) || ($d['decode_status']??'malformed') === 'malformed') return;
        $src = self::address($d['src']);
        $dst = self::address($d['dst']);
        if ($src === null || $dst === null || strlen($src[0]) !== strlen($dst[0])) return;
        if ($captured < 0 || $wire < $captured) throw new RuntimeException('Invalid conversation byte counts.');

        $protocol = (string) $d['protocol'];
        // Both ports must be observed on a structurally valid, nonfragmented header.
        $ports = in_array($protocol,['TCP','UDP'],true)
            && ($d['transport_header_valid']??false) === true
            && !($d['fragmented']??false)
            && isset($d['sport'],$d['dport'])
            && is_int($d['sport']) && is_int($d['dport'])
            && $d['sport'] >= 0 && $d['sport'] <= 65535 && $d['dport'] >= 0 && $d['dport'] <= 65535;
        $sport = $ports ? $d['sport'] : null;
        $dport = $ports ? $d['dport'] : null;

        $srcHost = $src[1];
        $dstHost = $dst[1];
        // Count distinct peers from the IP pair table, excluding the host itself.
        $ipOrder = strcmp($src[0],$dst[0]);
        $pairA = $ipOrder <= 0 ? $srcHost : $dstHost;
        $pairB = $ipOrder <= 0 ? $dstHost : $srcHost;
        $pairKey = $pairA.' | '.$pairB;

        $order = $ipOrder !== 0 ? $ipOrder : ($sport <=> $dport);
        $a = $order <= 0 ? self::label($srcHost,$sport) : self::label($dstHost,$dport);
        $b = $order <= 0 ? self::label($dstHost,$dport) : self::label($srcHost,$sport);
        // Delimiters cannot occur inside canonical numeric IPs or numeric ports.
        // IPv6 with ports is bracketed, so portless IPv6 and socket labels cannot collide.
        $flowKey = $a.' | '.$b.' | '.$protocol;

        $srcRow=$this->store->get('hosts',$srcHost);
        $dstRow=$srcHost===$dstHost?$srcRow:$this->store->get('hosts',$dstHost);
        $pair=$this->store->get('pairs',$pairKey);
        $flow=$this->store->get('flows',$flowKey);
        $newSrc=$srcRow===null; $newDst=$dstRow===null;
        $newPair=$pair===null; $newFlow=$flow===null;
        $newHosts=(int)$newSrc+(int)($srcHost!==$dstHost && $newDst);
        if ($this->store->count('hosts')+$newHosts>$this->limit) throw new RuntimeException('IP endpoint group limit exceeded.');
        if ($newPair && $this->store->count('pairs') >= $this->limit) throw new RuntimeException('IP pair group limit exceeded.');
        if ($newFlow && $this->store->count('flows') >= $this->limit) throw new RuntimeException('Conversation group limit exceeded.');

        $srcRow??=self::host($srcHost);
        $dstRow??=self::host($dstHost);
        $pair??=self::group($pairA,$pairB);
        $flow??=self::group($a,$b)+['protocol'=>$protocol,'port_scope'=>$ports?'ports':'ip-only'];
        if ($newPair && $srcHost!==$dstHost) {
            ++$srcRow['peers']; ++$dstRow['peers'];
        }
        self::direction($srcRow,'sent',$captured,$wire);
        self::bounds($srcRow,$timestampNs);
        if ($srcHost===$dstHost) {
            self::direction($srcRow,'received',$captured,$wire);
            ++$srcRow['self_packets'];
            $this->store->set('hosts',$srcHost,$srcRow,$newSrc);
        } else {
            self::direction($dstRow,'received',$captured,$wire);
            self::bounds($dstRow,$timestampNs);
            $this->store->set('hosts',$srcHost,$srcRow,$newSrc);
            $this->store->set('hosts',$dstHost,$dstRow,$newDst);
        }
        self::add($pair,$ipOrder,$captured,$wire,$timestampNs);
        self::add($flow,$order,$captured,$wire,$timestampNs);
        $this->store->set('pairs',$pairKey,$pair,$newPair);
        $this->store->set('flows',$flowKey,$flow,$newFlow);
        ++$this->totals['packets'];
        $this->totals['bytes'] += $captured;
        $this->totals['wire_bytes'] += $wire;
    }

    public function summary(): array
    {
        $this->hosts=$this->store->rows('hosts');
        $this->pairs=$this->store->rows('pairs');
        $this->flows=$this->store->rows('flows');
        // Repository limit bounds all three maps. Sort by observed volume, then key for ties.
        uksort($this->hosts,fn($a,$b)=>(
            $this->hosts[$b]['sent_packets']+$this->hosts[$b]['received_packets']-$this->hosts[$b]['self_packets']
        ) <=> (
            $this->hosts[$a]['sent_packets']+$this->hosts[$a]['received_packets']-$this->hosts[$a]['self_packets']
        ) ?: strcmp($a,$b));
        uksort($this->pairs,fn($a,$b)=>$this->pairs[$b]['packets']<=>$this->pairs[$a]['packets'] ?: strcmp($a,$b));
        uksort($this->flows,fn($a,$b)=>$this->flows[$b]['packets']<=>$this->flows[$a]['packets'] ?: strcmp($a,$b));

        $sources = [];
        $destinations = [];
        foreach ($this->hosts as $host=>$row) {
            if ($row['sent_packets'] > 0) $sources[$host] = $row['sent_packets'];
            if ($row['received_packets'] > 0) $destinations[$host] = $row['received_packets'];
        }
        arsort($sources);
        arsort($destinations);
        return [
            'endpoints'=>$this->hosts,'ip_pairs'=>$this->pairs,'conversations'=>$this->flows,
            'sources'=>$sources,'destinations'=>$destinations,'conversation_totals'=>$this->totals,
        ];
    }

    /** Packed address determines ordering and canonical text determines display identity. */
    private static function address(string $ip): ?array
    {
        $packed = @inet_pton($ip);
        if ($packed === false) return null;
        return [$packed,inet_ntop($packed)];
    }

    private static function label(string $ip, ?int $port): string
    {
        if ($port === null) return $ip;
        return (str_contains($ip,':') ? '['.$ip.']' : $ip).':'.$port;
    }

    private static function host(string $host): array
    {
        return [
            'ip'=>$host,'peers'=>0,'sent_packets'=>0,'received_packets'=>0,
            'sent_bytes'=>0,'received_bytes'=>0,'sent_wire_bytes'=>0,'received_wire_bytes'=>0,
            'self_packets'=>0,'first_ns'=>null,'last_ns'=>null,
        ];
    }

    private static function group(string $a,string $b): array
    {
        return [
            'endpoint_a'=>$a,'endpoint_b'=>$b,'packets'=>0,'bytes'=>0,'wire_bytes'=>0,
            'a_to_b_packets'=>0,'a_to_b_bytes'=>0,'a_to_b_wire_bytes'=>0,
            'b_to_a_packets'=>0,'b_to_a_bytes'=>0,'b_to_a_wire_bytes'=>0,
            'same_endpoint_packets'=>0,'same_endpoint_bytes'=>0,'same_endpoint_wire_bytes'=>0,
            'timed_packets'=>0,'untimed_packets'=>0,'first_ns'=>null,'last_ns'=>null,
        ];
    }

    private static function direction(array &$row,string $prefix,int $captured,int $wire): void
    {
        ++$row[$prefix.'_packets'];
        $row[$prefix.'_bytes'] += $captured;
        $row[$prefix.'_wire_bytes'] += $wire;
    }

    private static function add(array &$row,int $order,int $captured,int $wire,?int $ns): void
    {
        ++$row['packets'];
        $row['bytes'] += $captured;
        $row['wire_bytes'] += $wire;
        self::direction($row,$order<0?'a_to_b':($order>0?'b_to_a':'same_endpoint'),$captured,$wire);
        ++$row[$ns===null?'untimed_packets':'timed_packets'];
        self::bounds($row,$ns);
    }

    private static function bounds(array &$row,?int $ns): void
    {
        if ($ns === null) return;
        if ($row['first_ns'] === null || $ns < $row['first_ns']) $row['first_ns'] = $ns;
        if ($row['last_ns'] === null || $ns > $row['last_ns']) $row['last_ns'] = $ns;
    }
}
