<?php

namespace Xolli\AntiVpn\Console\Commands;

use Illuminate\Console\Command;
use Throwable;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Services\IpLists;

class RefreshListsCommand extends Command
{
    protected $signature = 'anti-vpn:refresh-lists {--only=* : tor, vpn, datacenter, malicious, countries}';

    protected $description = 'Download and compile the IP lists (Tor, VPN, datacenter, malicious, countries).';

    public function handle(IpLists $lists): int
    {
        $failed = false;
        foreach ($this->option('only') ?: IpLists::names() as $name) {
            try {
                $result = $lists->refresh([$name]);
                $this->info("$name: " . ($result[$name] ?? 0) . ' entries');
            } catch (Throwable $e) {
                $failed = true;
                report($e);
                $this->error("$name: " . $e->getMessage());
            }
        }

        Detector::bumpVersion();

        return $failed ? self::FAILURE : self::SUCCESS;
    }
}
