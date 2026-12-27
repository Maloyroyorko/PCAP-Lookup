<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use PDO;
use PDOStatement;
use RuntimeException;
use Throwable;

/** Only aggregate rows are stored; no packet data, uploaded names or capture files. */
interface AggregateStore
{
    public function get(string $kind,string $key): ?array;
    public function set(string $kind,string $key,array $row,bool $new): void;
    public function count(string $kind): int;
    public function rows(string $kind): array;
    public function close(): void;
}

final class MemoryAggregateStore implements AggregateStore
{
    private array $maps=['hosts'=>[],'pairs'=>[],'flows'=>[]];
    public function get(string $kind,string $key): ?array { return $this->maps[$kind][$key]??null; }
    public function set(string $kind,string $key,array $row,bool $new): void { $this->maps[$kind][$key]=$row; }
    public function count(string $kind): int { return count($this->maps[$kind]); }
    public function rows(string $kind): array { return $this->maps[$kind]; }
    public function close(): void { $this->maps=['hosts'=>[],'pairs'=>[],'flows'=>[]]; }
}

final class SqliteAggregateStore implements AggregateStore
{
    private ?PDO $db=null;
    private ?PDOStatement $read=null;
    private ?PDOStatement $write=null;
    private ?string $directory=null;
    private array $counts=['hosts'=>0,'pairs'=>0,'flows'=>0];

    public function __construct()
    {
        if (!ProcessingOptions::sqliteAvailable()) throw new RuntimeException('PDO SQLite is not available.');
        $root=realpath(ini_get('upload_tmp_dir')?:sys_get_temp_dir());
        if ($root===false || !is_dir($root)) throw new RuntimeException('Invalid aggregate temporary directory.');
        $dir=rtrim($root,'/\\').DIRECTORY_SEPARATOR.'pcap-aggregate-'.bin2hex(random_bytes(16));
        if (!@mkdir($dir,0700)) throw new RuntimeException('Could not create private aggregate workspace.');
        $this->directory=$dir;
        try {
            $database=$dir.DIRECTORY_SEPARATOR.'aggregates.sqlite';
            $this->db=new PDO('sqlite:'.$database,null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
            @chmod($database,0600);
            // Ephemeral single-writer store, bounded page cache and database size (64 MiB).
            // No durability promise; a failed/cancelled request discards the workspace.
            $this->db->exec('PRAGMA page_size=4096');
            $this->db->exec('PRAGMA max_page_count=16384');
            $this->db->exec('PRAGMA cache_size=-2048');
            $this->db->exec('PRAGMA journal_mode=OFF');
            $this->db->exec('PRAGMA temp_store=FILE');
            $this->db->exec('CREATE TABLE aggregates (kind TEXT NOT NULL, group_key TEXT NOT NULL, row_json TEXT NOT NULL, PRIMARY KEY (kind,group_key)) WITHOUT ROWID');
            $this->read=$this->db->prepare('SELECT row_json FROM aggregates WHERE kind=? AND group_key=?');
            $this->write=$this->db->prepare('INSERT INTO aggregates(kind,group_key,row_json) VALUES(?,?,?) ON CONFLICT(kind,group_key) DO UPDATE SET row_json=excluded.row_json');
            $this->db->beginTransaction();
        } catch (Throwable $e) {
            $this->close();
            throw new RuntimeException('Could not initialize aggregate storage.',0,$e);
        }
    }
    public function get(string $kind,string $key): ?array
    {
        $this->read->execute([$kind,$key]);
        $value=$this->read->fetchColumn();
        $this->read->closeCursor();
        return $value===false?null:json_decode($value,true,512,JSON_THROW_ON_ERROR);
    }
    public function set(string $kind,string $key,array $row,bool $new): void
    {
        $this->write->execute([$kind,$key,json_encode($row,JSON_THROW_ON_ERROR)]);
        if ($new) ++$this->counts[$kind];
    }
    public function count(string $kind): int { return $this->counts[$kind]; }
    public function rows(string $kind): array
    {
        $q=$this->db->prepare('SELECT group_key,row_json FROM aggregates WHERE kind=?');
        $q->execute([$kind]);
        $rows=[];
        while ($row=$q->fetch(PDO::FETCH_ASSOC)) $rows[$row['group_key']]=json_decode($row['row_json'],true,512,JSON_THROW_ON_ERROR);
        $q->closeCursor();
        return $rows;
    }
    public function close(): void
    {
        $this->read=null;
        $this->write=null;
        // Closing an unfinished transaction discards this ephemeral database.
        $this->db=null;
        if ($this->directory!==null) {
            foreach (['aggregates.sqlite','aggregates.sqlite-journal','aggregates.sqlite-wal','aggregates.sqlite-shm'] as $name) {
                $path=$this->directory.DIRECTORY_SEPARATOR.$name;
                if (is_file($path)) @unlink($path);
            }
            @rmdir($this->directory);
            $this->directory=null;
        }
    }
    public function __destruct() { $this->close(); }
}
