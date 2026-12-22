<?php

namespace Xolli\AntiVpn\Console\Commands;

use Illuminate\Console\Command;
use Xolli\AntiVpn\Services\Detector;

class CheckIpCommand extends Command
{
    protected $signature = 'anti-vpn:check {ip} {--fresh : Ignore the cached result}';

    protected $description = 'Analyse an IP and show the detected categories and the decision.';

    public function handle(Detector $detector): int
    {
        $ip = (string) $this->argument('ip');
        $analysis = $detector->analyze($ip, (bool) $this->option('fresh'));
        $decision = $detector->evaluate(null, $ip);
        $this->line('Categories : ' . (implode(', ', $analysis['categories']) ?: 'none'));
        $this->line('Country    : ' . ($analysis['country'] ?? '-'));
        $this->line('Sources    : ' . json_encode($analysis['sources'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        $this->line('Decision   : ' . $decision['action']);

        return self::SUCCESS;
    }
}
