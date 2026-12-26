<?php
declare(strict_types=1);

namespace PcapLookup\Analysis;

use RuntimeException;

/** Cooperative checkpoints; no background jobs or persistent capture state. */
final class ProcessingBudget
{
    private int $started;
    private int $packets=0;
    private int $bytes=0;
    private int $lastReport=-1;
    public function __construct(private readonly ProcessingOptions $options,private readonly mixed $progress=null,private readonly mixed $cancel=null)
    {
        $this->started=hrtime(true);
    }

    public function checkpoint(): void
    {
        if ($this->cancel!==null && ($this->cancel)()===true) throw new RuntimeException('Analysis cancelled.');
        if (hrtime(true)-$this->started >= $this->options->limits['seconds']*1000000000) {
            throw new RuntimeException('Analysis deadline exceeded.');
        }
    }

    public function observe(int $bytes): void
    {
        $this->checkpoint();
        if (++$this->packets>$this->options->limits['packets']) throw new RuntimeException('Configured packet limit exceeded.');
        $this->bytes+=$bytes;
        if ($this->packets%1000===0) $this->notify(false);
    }

    public function notify(bool $complete): void
    {
        $this->checkpoint();
        if ($this->progress!==null && ($complete || $this->lastReport!==$this->packets)) {
            ($this->progress)(['packets'=>$this->packets,'captured_bytes'=>$this->bytes,'complete'=>$complete]);
            $this->lastReport=$this->packets;
        }
    }

    public function summary(): array
    {
        return ['backend'=>$this->options->backend,'limits'=>$this->options->limits,
            'packets_processed'=>$this->packets,'captured_bytes_processed'=>$this->bytes];
    }
}
