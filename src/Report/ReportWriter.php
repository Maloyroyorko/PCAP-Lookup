<?php
declare(strict_types=1);

namespace PcapLookup\Report;

use RuntimeException;

/** JSON and reversible long-form CSV of the same bounded projection. */
final class ReportWriter
{
    public static function json(array $report): string
    {
        return json_encode($report,JSON_THROW_ON_ERROR|JSON_PRETTY_PRINT|JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE)."\n";
    }

    public static function csv(array $report): string
    {
        $stream=fopen('php://memory','w+');
        if ($stream===false) throw new RuntimeException('Could not create report.');
        try {
            self::row($stream,['path','value_type','value']);
            self::flatten($stream,$report,'');
            rewind($stream);
            $body=stream_get_contents($stream);
            if ($body===false) throw new RuntimeException('Could not read report.');
            return $body;
        } finally { fclose($stream); }
    }

    /** JSON-pointer paths preserve repeated rows, keys and exact typed values. */
    private static function flatten($stream,mixed $value,string $path): void
    {
        if (is_array($value) && $value!==[]) {
            foreach ($value as $key=>$child) {
                self::flatten($stream,$child,$path.'/'.str_replace(['~','/'],['~0','~1'],(string)$key));
            }
            return;
        }
        $type=match(true) {
            $value===null=>'null', is_int($value)=>'integer', is_bool($value)=>'boolean',
            is_string($value)=>'string', $value===[]=>'empty_array',
            default=>throw new RuntimeException('Unsupported report value.'),
        };
        $text=match($type) {'null'=>'','empty_array'=>'[]','boolean'=>$value?'true':'false',default=>(string)$value};
        // Spreadsheet formula defense: explicit string escape indicator makes reversal possible.
        if ($type==='string' && self::formulaLike($text)) {
            $text="'".$text; $type='string_escaped';
        }
        // Paths begin with '/' and are never spreadsheet formula expressions.
        self::row($stream,[$path,$type,$text]);
    }

    private static function formulaLike(string $value): bool
    {
        return preg_match('/\A(?:[\s\p{Z}\x{FEFF}]*[=+\-@]|[\x00-\x1f])/u',$value)===1;
    }

    private static function row($stream,array $fields): void
    {
        // Disable proprietary backslash escaping; quote embedded quotes per CSV.
        if (fputcsv($stream,$fields,',','"','',"\r\n")===false) throw new RuntimeException('Could not write report.');
    }
}
