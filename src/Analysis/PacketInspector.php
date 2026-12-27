<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

/** Streaming page selection. Never stores a capture, raw packet or entire index. */
final class PacketInspector
{
    private int $seen = 0;
    private int $matched = 0;
    private array $rows = [];

    public function __construct(private readonly InspectorQuery $query) {}

    public function observe(array $packet, array $decoded): void
    {
        ++$this->seen;
        $endpoints = InspectorQuery::endpoints($decoded);
        if (!$this->query->matches($decoded['protocol'],$endpoints)) return;
        ++$this->matched;
        $skip = ($this->query->page-1)*InspectorQuery::PAGE_SIZE;
        if ($this->matched <= $skip || count($this->rows)>=InspectorQuery::PAGE_SIZE) return;
        [$src,$dst,$sport,$dport] = $endpoints;
        // Explicit allowlist: no payload, raw bytes, MAC, sequence numbers, names or arbitrary fields.
        $this->rows[] = [
            'number'=>$packet['number'], 'offset'=>$packet['offset'],
            'section'=>$packet['section']??null, 'interface_id'=>$packet['interface_id']??null,
            'timestamp_ns'=>$packet['timestamp_ns'], 'link'=>$packet['link'],
            'captured'=>$packet['captured'], 'wire'=>$packet['wire'],
            'protocol'=>$decoded['protocol'], 'src'=>$src, 'dst'=>$dst, 'sport'=>$sport, 'dport'=>$dport,
            'decode_status'=>$decoded['decode_status'],
            'transport_status'=>$decoded['transport_status']??'not_applicable',
            'ip_version'=>$decoded['ip_version']??null,
            'fragmented'=>$decoded['fragmented']??false,
            'vlan_count'=>count($decoded['vlan_tags']??[]),
            'tcp_flags'=>$sport!==null && $decoded['protocol']==='TCP' ? ($decoded['tcp_flags']??[]) : [],
            'application_basis'=>$decoded['application_basis']??'not_applicable',
            'application_protocol'=>$decoded['application_protocol']??null,
        ];
    }

    public function summary(): array
    {
        return [
            'filters'=>$this->query->fields, 'page'=>$this->query->page, 'page_size'=>InspectorQuery::PAGE_SIZE,
            'seen'=>$this->seen, 'matched'=>$this->matched,
            'page_count'=>intdiv($this->matched+InspectorQuery::PAGE_SIZE-1,InspectorQuery::PAGE_SIZE),
            'rows'=>$this->rows,
        ];
    }
}
