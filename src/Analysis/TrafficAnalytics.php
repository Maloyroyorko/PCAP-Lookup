<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use RuntimeException;

/** Capture-record analytics only; bounded, single-pass UTC time buckets. */
final class TrafficAnalytics
{
    public const MAX_BUCKETS = 120;
    public const TOP_LIMIT = 10;
    public function __construct(private readonly int $portLimit=10000) {}
    private const ZERO = ['packets'=>0,'bytes'=>0,'wire_bytes'=>0];

    private int $width = 1;
    private ?int $firstSecond = null;
    private ?int $lastSecond = null;
    private array $buckets = [];
    private array $untimed = self::ZERO;
    private array $protocols = [];
    private array $ports = [];
    private array $withoutPort = self::ZERO;

    public function observe(array $decoded, int $captured, int $wire, ?int $timestampNs): void
    {
        if ($captured < 0 || $wire < $captured) throw new RuntimeException('Invalid traffic byte counts.');
        $counts = ['packets'=>1,'bytes'=>$captured,'wire_bytes'=>$wire];
        $protocol = $decoded['protocol'];
        $this->protocols[$protocol] ??= self::ZERO;
        self::add($this->protocols[$protocol], $counts);

        if ($timestampNs === null) {
            self::add($this->untimed, $counts);
        } else {
            // Floor, not truncation toward zero, for pre-epoch timestamps.
            $second = self::floorDiv($timestampNs, 1000000000);
            $this->firstSecond = $this->firstSecond === null ? $second : min($this->firstSecond, $second);
            $this->lastSecond = $this->lastSecond === null ? $second : max($this->lastSecond, $second);
            // Whole seconds lie within +/- 9.3 billion for signed int64 nanoseconds.
            // Doubling and index subtraction therefore cannot overflow.
            while (self::floorDiv($this->lastSecond, $this->width) - self::floorDiv($this->firstSecond, $this->width) >= self::MAX_BUCKETS) {
                $this->width *= 2;
                $merged = [];
                foreach ($this->buckets as $oldIndex=>$row) {
                    $index = self::floorDiv($oldIndex, 2);
                    $merged[$index] ??= self::ZERO;
                    self::add($merged[$index], $row);
                }
                $this->buckets = $merged;
            }
            $index = self::floorDiv($second, $this->width);
            $this->buckets[$index] ??= self::ZERO;
            self::add($this->buckets[$index], $counts);
        }

        // A single destination port per eligible TCP/UDP packet; no source-port double count.
        if (in_array($protocol, ['TCP','UDP'], true)
            && ($decoded['decode_status'] ?? 'malformed') !== 'malformed'
            && ($decoded['transport_header_valid'] ?? false) === true
            && !($decoded['fragmented'] ?? false)
            && isset($decoded['src'], $decoded['dst'], $decoded['sport'], $decoded['dport'])
            && is_int($decoded['dport']) && $decoded['dport'] >= 0 && $decoded['dport'] <= 65535) {
            $key = $protocol . ' ' . $decoded['dport'];
            if (!isset($this->ports[$key]) && count($this->ports) >= $this->portLimit) {
                throw new RuntimeException('Traffic port group limit exceeded.');
            }
            $this->ports[$key] ??= self::ZERO;
            self::add($this->ports[$key], $counts);
        } else {
            self::add($this->withoutPort, $counts);
        }
    }

    public function summary(array $capture): array
    {
        $timeline = [];
        if ($this->firstSecond !== null) {
            $first = self::floorDiv($this->firstSecond, $this->width);
            $last = self::floorDiv($this->lastSecond, $this->width);
            for ($i=$first; $i<=$last; ++$i) {
                $timeline[] = ['start_seconds'=>$i*$this->width] + ($this->buckets[$i] ?? self::ZERO);
            }
        }
        $total = array_intersect_key($capture, self::ZERO);
        $protocols = self::rank($this->protocols);
        $ports = self::rank($this->ports);
        $senders = [];
        $receivers = [];
        foreach ($capture['endpoints'] as $ip=>$host) {
            if ($host['sent_packets'] > 0) {
                foreach (self::ZERO as $field=>$_) $senders[$ip][$field] = $host['sent_'.$field];
            }
            if ($host['received_packets'] > 0) {
                foreach (self::ZERO as $field=>$_) $receivers[$ip][$field] = $host['received_'.$field];
            }
        }
        $unassigned = $capture['unassigned_ip_totals'];

        // Fail closed rather than show inconsistent chart totals.
        foreach ([
            [array_values($protocols), self::ZERO],
            [$timeline, $this->untimed],
            [array_values($ports), $this->withoutPort],
            [array_values($senders), $unassigned],
            [array_values($receivers), $unassigned],
        ] as [$rows,$remainder]) {
            foreach ($rows as $row) self::add($remainder, $row);
            foreach (self::ZERO as $field=>$_) {
                if ($remainder[$field] !== $total[$field]) throw new RuntimeException('Traffic analytics totals do not reconcile.');
            }
        }
        return [
            'timeline'=>['width_seconds'=>$this->width,'buckets'=>$timeline,'untimed'=>$this->untimed],
            'protocols'=>self::top($protocols, self::ZERO, 'Other protocols', 'Unassigned'),
            'destination_ports'=>self::top($ports, $this->withoutPort, 'Other destination ports', 'No validated destination port'),
            'senders'=>self::top(self::rank($senders), $unassigned, 'Other source IPs', 'Unassigned source IP'),
            'receivers'=>self::top(self::rank($receivers), $unassigned, 'Other destination IPs', 'Unassigned destination IP'),
        ];
    }

    /** Deterministic ranking by packet count; byte charts retain this same order. */
    private static function rank(array $rows): array
    {
        uksort($rows, static fn($a,$b)=>$rows[$b]['packets'] <=> $rows[$a]['packets'] ?: strcmp((string)$a,(string)$b));
        return $rows;
    }

    private static function top(array $rows, array $unassigned, string $otherLabel, string $unassignedLabel): array
    {
        $result = [];
        $other = self::ZERO;
        foreach ($rows as $label=>$row) {
            if (count($result) < self::TOP_LIMIT) $result[] = ['label'=>(string)$label] + $row;
            else self::add($other,$row);
        }
        if ($other['packets'] > 0) $result[] = ['label'=>$otherLabel] + $other;
        if ($unassigned['packets'] > 0) $result[] = ['label'=>$unassignedLabel] + $unassigned;
        return $result;
    }

    private static function floorDiv(int $a, int $b): int
    {
        return intdiv($a,$b) - (int) ($a % $b < 0);
    }

    private static function add(array &$to, array $from): void
    {
        foreach (self::ZERO as $field=>$_) $to[$field] += $from[$field];
    }
}
