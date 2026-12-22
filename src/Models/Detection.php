<?php

namespace Xolli\AntiVpn\Models;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Prunable;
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

    /** Log kept for the number of days set in the settings (90 by default). */
    public function prunable(): Builder
    {
        return static::where('created_at', '<', now()->subDays(max(1, Settings::int('retention_days'))));
    }
}
