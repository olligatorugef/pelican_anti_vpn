<?php

namespace Xolli\AntiVpn\Filament\Admin\Resources\Detections\Widgets;

use Filament\Widgets\StatsOverviewWidget;
use Filament\Widgets\StatsOverviewWidget\Stat;
use Illuminate\Support\Facades\DB;
use Xolli\AntiVpn\Models\Detection;
use Xolli\AntiVpn\Support\Settings;

class DetectionStats extends StatsOverviewWidget
{
    protected ?string $pollingInterval = '30s';

    private static function t(string $key, array $replace = []): string
    {
        return trans('anti-vpn::messages.stats.' . $key, $replace);
    }

    protected function getStats(): array
    {
        $day = now()->subDay();
        $week = now()->subWeek();

        // Detections per day over the last 7 days, for the sparklines.
        $perDay = fn (?string $action = null) => collect(range(6, 0))->map(fn ($i) => Detection::withoutAllowed()
            ->when($action, fn ($q) => $q->where('action', $action))
            ->whereBetween('created_at', [now()->subDays($i + 1), now()->subDays($i)])
            ->count())->all();

        $top = [];
        Detection::withoutAllowed()->where('created_at', '>=', $week)->pluck('categories')->each(function ($categories) use (&$top) {
            foreach ((array) $categories as $c) {
                $top[$c] = ($top[$c] ?? 0) + 1;
            }
        });
        arsort($top);
        $topCategory = array_key_first($top);

        $topCountry = Detection::withoutAllowed()->where('created_at', '>=', $week)->whereNotNull('country')
            ->select('country', DB::raw('count(*) as total'))->groupBy('country')->orderByDesc('total')->first();

        $blocking = collect(Settings::CATEGORIES)->filter(fn ($c) => Settings::action($c) === 'block')->count();

        return [
            Stat::make(self::t('last_24h'), Detection::withoutAllowed()->where('created_at', '>=', $day)->count())
                ->description(self::t('unique_ips', ['count' => Detection::withoutAllowed()->where('created_at', '>=', $day)->distinct()->count('ip')]))
                ->icon('tabler-radar')
                ->chart($perDay())
                ->color('warning'),
            Stat::make(self::t('blocked_24h'), Detection::withoutAllowed()->where('created_at', '>=', $day)->where('action', 'blocked')->count())
                ->description(Settings::blockingDisabled() ? self::t('blocking_disabled') : self::t('blocking_categories', ['count' => $blocking]))
                ->icon('tabler-ban')
                ->chart($perDay('blocked'))
                ->color('danger'),
            Stat::make(self::t('top_category'), $topCategory ? Settings::label($topCategory) : '—')
                ->description($topCategory ? self::t('top_count', ['count' => $top[$topCategory]]) : self::t('nothing'))
                ->icon('tabler-category'),
            Stat::make(self::t('top_country'), $topCountry?->country ?? '—')
                ->description($topCountry ? self::t('top_count', ['count' => $topCountry->total]) : self::t('nothing'))
                ->icon('tabler-world'),
        ];
    }
}
