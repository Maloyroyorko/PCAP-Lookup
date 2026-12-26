<?php
declare(strict_types=1);

namespace PcapLookup\Http;

use PcapLookup\Analyzer;
use PcapLookup\Analysis\InspectorQuery;
use PcapLookup\Analysis\AnomalyThresholds;
use PcapLookup\Analysis\ProcessingOptions;
use PcapLookup\Report\ReportBuilder;
use PcapLookup\Report\ReportWriter;

use InvalidArgumentException;
use RuntimeException;
use Throwable;

require_once __DIR__.'/../Report/ReportBuilder.php';
require_once __DIR__.'/../Report/ReportWriter.php';

/**
 * Accept only PHP-managed uploads. Never use a supplied filename as a path.
 * Capture data is parsed in the private PHP temporary directory and discarded.
 */
final class UploadController
{
    public const MAX_BYTES = 16 * 1024 * 1024;
    private const MAX_REQUEST_BYTES = self::MAX_BYTES + 65536;

    public function handle(array $server, array $post, array $files, string $csrf): array
    {
        $method = $server['REQUEST_METHOD'] ?? 'GET';
        if ($method === 'GET') {
            return $this->result(200);
        }
        if ($method !== 'POST') {
            return $this->result(405, 'Only GET and POST are supported.');
        }

        // PHP can discard all POST fields when post_max_size is exceeded.
        $length = $server['CONTENT_LENGTH'] ?? '';
        if (is_scalar($length) && ctype_digit((string) $length)
            && (float) $length > self::MAX_REQUEST_BYTES) {
            return $this->result(413, 'The upload exceeds the 16 MiB capture limit.');
        }

        $token = $post['csrf'] ?? null;
        if (!is_string($token) || !hash_equals($csrf, $token)) {
            return $this->result(403, 'Invalid form token. Refresh the page and try again.');
        }

        $upload = $files['capture'] ?? null;
        if (!is_array($upload) || !is_int($upload['error'] ?? null)) {
            return $this->result(400, 'Choose exactly one capture file.');
        }
        if (in_array($upload['error'], [UPLOAD_ERR_INI_SIZE, UPLOAD_ERR_FORM_SIZE], true)) {
            return $this->result(413, 'The capture exceeds the configured upload limit.');
        }
        if ($upload['error'] !== UPLOAD_ERR_OK) {
            return $this->result(400, 'The upload did not finish. Choose a capture and retry.');
        }

        $path = $upload['tmp_name'] ?? null;
        if (!is_string($path) || !is_uploaded_file($path)) {
            return $this->result(400, 'The uploaded capture could not be verified.');
        }
        try {
            // Use the server-observed file size, never the browser's metadata.
            $size = filesize($path);
            if ($size === false || $size < 24) {
                return $this->result(422, 'Capture is empty or incomplete.');
            }
            if ($size > self::MAX_BYTES) {
                return $this->result(413, 'The capture exceeds the 16 MiB limit.');
            }
            $handle = @fopen($path, 'rb');
            if ($handle === false) {
                return $this->result(400, 'The uploaded capture could not be read.');
            }
            try {
                $magic = bin2hex((string) fread($handle, 4));
            } finally {
                fclose($handle);
            }
            if (!in_array($magic, ['d4c3b2a1', 'a1b2c3d4', '4d3cb2a1', 'a1b23c4d', '0a0d0d0a'], true)) {
                return $this->result(415, 'Only classic PCAP and PCAPNG captures are supported.');
            }
            $format = array_key_exists('report_format',$post) ? $post['report_format'] : 'dashboard';
            if (!is_string($format) || !in_array($format,['dashboard','json','csv','print'],true)) {
                return $this->result(400,'Invalid report format.');
            }
            $query = InspectorQuery::fromInput($post);
            $thresholds = AnomalyThresholds::fromInput($post);
            $options=ProcessingOptions::fromInput($post);
            if ($size>$options->limits['file_bytes']) return $this->result(413,'Capture exceeds the configured byte limit.');
            if ($options->backend==='sqlite' && !ProcessingOptions::sqliteAvailable()) return $this->result(422,'PDO SQLite is not installed. Select memory processing.');
            $data = (new Analyzer())->analyze($path,$format==='dashboard'?$query:null,$thresholds,$options);
            $sha = hash_file('sha256',$path);
            if ($sha===false) throw new RuntimeException('Could not hash capture.');
            $data['capture_identity']=['sha256'=>$sha,'file_bytes'=>$size];
            if ($format==='dashboard') return $this->result(200,'',$data);
            $report = ReportBuilder::build($data);
            $body = match ($format) {
                'json'=>ReportWriter::json($report), 'csv'=>ReportWriter::csv($report), default=>null,
            };
            return $this->result(200) + ['report_format'=>$format,'report'=>$report,'report_body'=>$body];
        } catch (InvalidArgumentException $exception) {
            return $this->result(400, 'Invalid filters, thresholds or processing settings. Use the ranges shown on the form.');
        } catch (RuntimeException $exception) {
            // Do not expose exception details, local paths or packet-derived content.
            return $this->result(422, 'The capture is malformed, incomplete, or exceeds an analysis limit.');
        } catch (Throwable $exception) {
            return $this->result(500, 'The analysis could not finish. Try a smaller capture.');
        } finally {
            // Do not move files into a persistent or public directory.
            if (is_uploaded_file($path)) {
                @unlink($path); // PHP also cleans up temporary uploads at request end.
            }
        }
    }

    private function result(int $status, string $error = '', ?array $data = null): array
    {
        return ['status' => $status, 'error' => $error, 'data' => $data];
    }
}
