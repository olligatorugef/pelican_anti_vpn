<?php

namespace Xolli\AntiVpn\Services;

use App\Models\User;
use Illuminate\Support\Facades\Http;
use Throwable;
use Xolli\AntiVpn\Support\Countries;
use Xolli\AntiVpn\Support\Settings;

/** Optional Discord alert for each new detection (already limited to one per IP/user/context per hour). */
class Notifier
{
    public static function validWebhook(?string $url): bool
    {
        return is_string($url) && preg_match('#^https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+$#', $url) === 1;
    }

    public function detection(?User $user, string $ip, array $categories, string $action, string $context, ?string $country): void
    {
        if (!Settings::bool('discord_enabled') || ($action !== 'blocked' && Settings::get('discord_events') !== 'all')) {
            return;
        }
        $webhook = (string) Settings::get('discord_webhook');
        if (!self::validWebhook($webhook)) {
            return;
        }

        $embed = [
            'title' => trans('anti-vpn::messages.discord.' . ($action === 'blocked' ? 'title_blocked' : 'title_logged')),
            'color' => $action === 'blocked' ? 0xDC2626 : 0xF59E0B,
            'fields' => array_values(array_filter([
                ['name' => trans('anti-vpn::messages.detections.ip'), 'value' => "`$ip`", 'inline' => true],
                ['name' => trans('anti-vpn::messages.detections.user'), 'value' => $user?->username ?? '—', 'inline' => true],
                ['name' => trans('anti-vpn::messages.detections.where'), 'value' => trans('anti-vpn::messages.contexts.' . $context), 'inline' => true],
                ['name' => trans('anti-vpn::messages.detections.detected'), 'value' => implode(', ', array_map(Settings::label(...), $categories)) ?: '—', 'inline' => false],
                $country ? ['name' => trans('anti-vpn::messages.detections.country'), 'value' => Countries::flag($country) . ' ' . Countries::name($country), 'inline' => true] : null,
            ])),
            'footer' => ['text' => 'Anti-VPN · ' . config('app.name')],
            'timestamp' => now()->toIso8601String(),
        ];

        $send = function () use ($webhook, $embed) {
            try {
                Http::timeout(4)->post($webhook, ['username' => 'Anti-VPN', 'embeds' => [$embed]]);
            } catch (Throwable $e) {
                report($e);
            }
        };

        // Sent after the response so the user never waits for Discord.
        app()->runningInConsole() ? $send() : app()->terminating($send);
    }

    /** Sends a test message, returns null on success or the error. */
    public function test(string $webhook): ?string
    {
        if (!self::validWebhook($webhook)) {
            return trans('anti-vpn::messages.settings.discord_invalid');
        }
        try {
            $response = Http::timeout(5)->post($webhook, ['username' => 'Anti-VPN', 'content' => trans('anti-vpn::messages.discord.test')]);

            return $response->successful() ? null : 'HTTP ' . $response->status();
        } catch (Throwable $e) {
            return $e->getMessage();
        }
    }
}
