<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use InvalidArgumentException;

/** Request-local integer thresholds. Defaults are illustrative, not a learned baseline. */
final class AnomalyThresholds
{
    // key => [default, minimum, maximum, label]
    public const FIELDS = [
        'minimum_packets'=>[50,1,200000,'Minimum eligible packets'],
        'reset_percent'=>[25,1,100,'TCP reset share (%)'],
        'peak_percent'=>[50,1,100,'Peak time-bucket share (%)'],
        'protocol_percent'=>[90,1,100,'Dominant protocol share (%)'],
        'port_count'=>[50,1,10000,'Distinct observed destination ports'],
        'captured_bytes'=>[8388608,1,16777216,'Captured-byte volume threshold'],
    ];

    private function __construct(public readonly array $values) {}

    public static function fromInput(array $input=[]): self
    {
        $values = [];
        foreach (self::FIELDS as $key=>[$default,$low,$high]) {
            $field = 'anomaly_'.$key;
            if (!array_key_exists($field,$input)) {
                $values[$key]=$default;
                continue;
            }
            $value = $input[$field];
            if (!is_string($value) || strlen($value)>8 || !ctype_digit($value)
                || (int)$value<$low || (int)$value>$high) {
                throw new InvalidArgumentException('Invalid anomaly threshold.');
            }
            $values[$key]=(int)$value;
        }
        return new self($values);
    }
}
