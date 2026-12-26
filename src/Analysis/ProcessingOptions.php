<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use InvalidArgumentException;

/** Request-local limits within the existing hard safety ceilings. */
final class ProcessingOptions
{
    public const FIELDS = [
        'file_bytes'=>[16777216,24,16777216,'Maximum capture bytes'],
        'packets'=>[200000,1,200000,'Maximum packet records'],
        'groups'=>[10000,1,10000,'Maximum groups per map'],
        'seconds'=>[120,1,120,'Cooperative analysis deadline (seconds)'],
    ];
    private function __construct(public readonly string $backend, public readonly array $limits) {}

    public static function fromInput(array $input=[]): self
    {
        $backend=array_key_exists('processing_backend',$input)?$input['processing_backend']:'memory';
        if (!is_string($backend) || !in_array($backend,['memory','sqlite'],true)) throw new InvalidArgumentException('Invalid processing backend.');
        $limits=[];
        foreach (self::FIELDS as $key=>[$default,$min,$max]) {
            $field='processing_'.$key;
            if (!array_key_exists($field,$input)) { $limits[$key]=$default; continue; }
            $v=$input[$field];
            if (!is_string($v) || strlen($v)>8 || !ctype_digit($v) || (int)$v<$min || (int)$v>$max) {
                throw new InvalidArgumentException('Invalid processing limit.');
            }
            $limits[$key]=(int)$v;
        }
        return new self($backend,$limits);
    }

    public static function sqliteAvailable(): bool
    {
        return class_exists(\PDO::class) && in_array('sqlite',\PDO::getAvailableDrivers(),true);
    }
}
