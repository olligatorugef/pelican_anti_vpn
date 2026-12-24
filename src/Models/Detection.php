<?php

namespace Xolli\AntiVpn\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Prunable;
use Symfony\Component\HttpFoundation\IpUtils;
use Xolli\AntiVpn\Support\Settings;

class Detection extends Model
{
    use Prunable;

    public const UPDATED_AT = null;

    protected $table = 'anti_vpn_detections';

    protected $guarded = ['id'];

    protected function casts(): array
    {
        return ['categories' => 'array', 'sources' => 'array', 'created_at' => 'datetime'];
    }

    /**
     * Hides the rows of allowed IPs and ranges, logged before they were allowed. The rows
     * are kept: they show again if the IP leaves the allow list.
     */
    public function scopeWithoutAllowed(Builder $query): void
    {
        $allowed = Settings::strings('ip_whitelist');
        $ranges = array_filter($allowed, fn (string $entry) => str_contains($entry, '/'));
        if ($ranges !== []) {
            // SQL cannot match ranges on every database, so the logged IPs are matched here.
            $logged = static::query()->distinct()->pluck('ip')->all();
            $allowed = [...$allowed, ...array_filter($logged, fn (string $ip) => IpUtils::checkIp($ip, $ranges))];
        }
        if ($allowed !== []) {
            $query->whereNotIn('ip', array_values(array_unique($allowed)));
        }
    }

    /** Log kept for the number of days set in the settings (90 by default). */
    public function prunable(): Builder
    {
        return static::where('created_at', '<', now()->subDays(max(1, Settings::int('retention_days'))));
    }
}
