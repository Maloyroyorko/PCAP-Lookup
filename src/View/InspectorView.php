<?php
declare(strict_types=1);

namespace PcapLookup\View;

final class InspectorView
{
    public static function fields(array $filters): void
    {
        ?>
        <details class="inspector-filter" id="inspector-filters" open>
            <summary>Packet inspector filters</summary>
            <p class="meta">Optional exact matches, either direction. An IP and port on the same side must belong to the same endpoint. Leaving fields blank matches all records.</p>
            <div class="inspector-fields">
                <?php foreach (['ip_a'=>'Endpoint A IP','port_a'=>'Endpoint A port','ip_b'=>'Endpoint B IP','port_b'=>'Endpoint B port','protocol'=>'Protocol category'] as $key=>$label): ?>
                    <label for="inspect_<?= $key ?>"><?= $label ?>
                        <input id="inspect_<?= $key ?>" name="inspect_<?= $key ?>" type="text" maxlength="<?= str_starts_with($key,'ip')?45:(str_starts_with($key,'port')?5:40) ?>" value="<?= self::e($filters[$key]??'') ?>" <?= str_starts_with($key,'port')?'inputmode="numeric"':'' ?> autocomplete="off">
                    </label>
                <?php endforeach; ?>
                <label for="inspect_scope">Port scope
                    <select id="inspect_scope" name="inspect_scope">
                        <?php foreach (['any'=>'Any','ports'=>'Validated TCP/UDP ports','ip-only'=>'IP headers without validated ports'] as $value=>$label): ?>
                            <option value="<?= $value ?>" <?= ($filters['scope']??'any')===$value?'selected':'' ?>><?= $label ?></option>
                        <?php endforeach; ?>
                    </select>
                </label>
                <label for="inspect_page">Page (50 records)
                    <input id="inspect_page" name="inspect_page" type="number" min="1" max="4000" step="1" value="<?= self::e($filters['page']??'1') ?>">
                </label>
            </div>
            <p class="meta">Filters and page apply only to the inspector. The dashboard still summarizes the entire capture. Re-select the same capture for each search or page; uploads are not retained.</p>
        </details>
        <?php
    }

    public static function render(array $data): void
    {
        ?>
        <section class="panel" id="packet-inspector">
            <h2>Packet inspector</h2>
            <p>Matched <?= number_format($data['matched']) ?> of <?= number_format($data['seen']) ?> records · Page <?= number_format($data['page']) ?> / <?= number_format($data['page_count']) ?> · <?= count($data['rows']) ?> displayed</p>
            <p class="meta">Record number and byte offset identify evidence within this capture (classic record header or PCAPNG block start). No raw payloads or sensitive application content. Filters do not change aggregate totals.</p>
            <?php if (!$data['rows']): ?><p>No records on this page. Change the filters or page and re-select the capture.</p><?php endif; ?>
            <div class="inspector-actions">
                <?php if ($data['page']>1): ?><button type="button" class="secondary" data-inspect-page="<?= $data['page']-1 ?>" hidden>Previous page</button><?php endif; ?>
                <?php if ($data['page']<$data['page_count']): ?><button type="button" class="secondary" data-inspect-page="<?= $data['page']+1 ?>" hidden>Next page</button><?php endif; ?>
            </div>
            <div class="scroll" tabindex="0" role="region" aria-label="Packet header records">
            <table class="inspector-table"><thead><tr><th scope="col">Record</th><th scope="col">Timestamp</th><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Protocol</th><th scope="col">Captured / wire bytes</th><th scope="col">Observed metadata</th></tr></thead><tbody>
            <?php foreach ($data['rows'] as $row): ?>
                <tr>
                    <th scope="row">#<?= $row['number'] ?><br><span class="meta">Offset <?= $row['offset'] ?></span></th>
                    <td><?= self::e(\formatTimestamp($row['timestamp_ns'])) ?></td>
                    <td><?= self::e(self::endpoint($row['src'],$row['sport'])) ?></td>
                    <td><?= self::e(self::endpoint($row['dst'],$row['dport'])) ?></td>
                    <td><?= self::e($row['protocol']) ?></td>
                    <td><?= number_format($row['captured']) ?> / <?= number_format($row['wire']) ?></td>
                    <td><details><summary>Header details</summary>
                        <dl class="inspector-details">
                            <dt>Link type</dt><dd><?= $row['link'] ?></dd>
                            <dt>Section / interface</dt><dd><?= $row['section']===null?'Classic PCAP':$row['section'].' / '.$row['interface_id'] ?></dd>
                            <dt>IP version</dt><dd><?= $row['ip_version']??'None' ?></dd>
                            <dt>Decode status</dt><dd><?= self::e($row['decode_status']) ?></dd>
                            <dt>Transport status</dt><dd><?= self::e($row['transport_status']) ?></dd>
                            <dt>Fragmented</dt><dd><?= $row['fragmented']?'Yes':'No' ?></dd>
                            <dt>VLAN tags</dt><dd><?= $row['vlan_count'] ?></dd>
                            <dt>TCP flags</dt><dd><?= self::e(implode(', ',$row['tcp_flags'])?:'None observed') ?></dd>
                            <dt>Application evidence</dt><dd><?= self::e($row['application_basis'].($row['application_protocol']!==null?' · '.$row['application_protocol']:'')) ?></dd>
                        </dl>
                    </details></td>
                </tr>
            <?php endforeach; ?>
            </tbody></table></div>
        </section>
        <?php
    }

    /** Prepare exact filter presets without automatically uploading or navigating. */
    public static function hostButton(string $ip): void
    {
        self::preset(['ip_a'=>$ip]);
    }

    public static function groupButton(array $row): void
    {
        $fields = ['protocol'=>$row['protocol']??'', 'scope'=>$row['port_scope']??'any'];
        foreach (['a','b'] as $side) {
            $label = $row['endpoint_'.$side];
            if ($fields['scope']==='ports') {
                $pos = strrpos($label,':');
                $fields['ip_'.$side] = trim(substr($label,0,$pos),'[]');
                $fields['port_'.$side] = substr($label,$pos+1);
            } else $fields['ip_'.$side] = $label;
        }
        self::preset($fields);
    }

    private static function preset(array $fields): void
    {
        echo '<button type="button" class="secondary inspector-preset" data-inspect-preset hidden';
        foreach (['ip_a','port_a','ip_b','port_b','protocol','scope'] as $field) {
            echo ' data-'.str_replace('_','-',$field).'="'.self::e($fields[$field]??($field==='scope'?'any':'')).'"';
        }
        echo '>Inspect</button>';
    }

    private static function endpoint(?string $ip, ?int $port): string
    {
        if ($ip===null) return '—';
        if ($port===null) return $ip;
        return (str_contains($ip,':')?'['.$ip.']':$ip).':'.$port;
    }

    private static function e(string $value): string
    {
        return htmlspecialchars($value,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');
    }
}
