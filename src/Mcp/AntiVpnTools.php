<?php

namespace Xolli\AntiVpn\Mcp;

use Xolli\AntiVpn\Models\Detection;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\Countries;
use Xolli\AntiVpn\Support\Permissions;
use Xolli\AntiVpn\Support\Settings;
use Xolli\PelicanMcp\Mcp\ToolContext;
use Xolli\PelicanMcp\Mcp\ToolException;
use Xolli\PelicanMcp\Mcp\Tools\ToolGroup;

/**
 * Anti-VPN tools for the Pelican MCP plugin, added through its documented extension point.
 * They use the admin scopes and the plugin's own role permissions.
 */
final class AntiVpnTools extends ToolGroup
{
    public function tools(): array
    {
        $canView = fn (ToolContext $ctx) => Permissions::can($ctx->user, Permissions::VIEW);
        $canManage = fn (ToolContext $ctx) => Permissions::can($ctx->user, Permissions::MANAGE);
        $ip = ['ip' => self::str('IPv4 or IPv6 address.')];

        return [
            $this->tool('avpn_check_ip', 'Check an IP', 'Tell whether an IP is a VPN, Tor, proxy, datacenter, malicious or out-of-country address, and what Anti-VPN would do with it (allow, log or block).',
                'admin:read', $ip, ['ip'], fn (array $a) => $this->check($a), ['readOnly' => true, 'visible' => $canView]),

            $this->tool('avpn_detections', 'Recent detections', 'List the latest suspicious connections Anti-VPN logged, newest first.',
                'admin:read', [
                    'limit' => self::int('How many, 1-100 (default 20).'),
                    'action' => self::str('Only "blocked" or "logged".', ['enum' => ['blocked', 'logged']]),
                    'ip' => self::str('Only this IP.'),
                ], [], fn (array $a) => $this->detections($a), ['readOnly' => true, 'visible' => $canView]),

            $this->tool('avpn_stats', 'Anti-VPN statistics', 'Counts of the last 24 hours and 7 days: detections, blocks, unique IPs, top categories and countries, and the current settings summary.',
                'admin:read', [], [], fn () => $this->stats(), ['readOnly' => true, 'visible' => $canView]),

            $this->tool('avpn_list_ip', 'Allow or block an IP', 'Put an IP (or CIDR range) on the allow list (never flagged) or the block list (always blocked), or take it off both. Applies at once.',
                'admin:write', $ip + [
                    'list' => self::str('"allow", "block" or "none" to remove it from both lists.', ['enum' => ['allow', 'block', 'none']]),
                ], ['ip', 'list'], fn (array $a) => $this->listIp($a), ['destructive' => true, 'visible' => $canManage]),
        ];
    }

    private function check(array $a): array
    {
        $ip = $this->ip($a['ip'] ?? '');
        $result = app(Detector::class)->evaluate(null, $ip);

        return [
            'ip' => $ip,
            'action' => $result['action'],
            'categories' => $result['categories'],
            'country' => $result['country'] ? Countries::name($result['country']) . " ({$result['country']})" : null,
            'allow_listed' => app(Detector::class)->isWhitelisted($ip),
            'block_listed' => in_array($ip, Settings::strings('ip_blocklist'), true),
        ];
    }

    private function detections(array $a): array
    {
        $limit = max(1, min(100, (int) ($a['limit'] ?? 20)));

        // Allowed IPs are left out, unless one is asked for.
        return Detection::query()
            ->when(empty($a['ip']), fn ($q) => $q->withoutAllowed())
            ->when(!empty($a['action']), fn ($q) => $q->where('action', $a['action']))
            ->when(!empty($a['ip']), fn ($q) => $q->where('ip', trim((string) $a['ip'])))
            ->latest('created_at')
            ->limit($limit)
            ->get()
            ->map(fn (Detection $d) => [
                'at' => $d->created_at?->toIso8601String(),
                'ip' => $d->ip,
                'country' => $d->country,
                'user' => $d->username,
                'categories' => $d->categories,
                'action' => $d->action,
                'context' => $d->context,
            ])->all();
    }

    private function stats(): array
    {
        $day = now()->subDay();
        $week = now()->subDays(7);
        $categories = [];
        Detection::withoutAllowed()->where('created_at', '>=', $week)->pluck('categories')->each(function ($list) use (&$categories) {
            foreach ((array) $list as $c) {
                $categories[$c] = ($categories[$c] ?? 0) + 1;
            }
        });
        arsort($categories);

        return [
            'enabled' => Settings::bool('enabled'),
            'last_24h' => [
                'detections' => Detection::withoutAllowed()->where('created_at', '>=', $day)->count(),
                'blocked' => Detection::withoutAllowed()->where('created_at', '>=', $day)->where('action', 'blocked')->count(),
                'unique_ips' => Detection::withoutAllowed()->where('created_at', '>=', $day)->distinct()->count('ip'),
            ],
            'last_7d' => [
                'detections' => Detection::withoutAllowed()->where('created_at', '>=', $week)->count(),
                'blocked' => Detection::withoutAllowed()->where('created_at', '>=', $week)->where('action', 'blocked')->count(),
                'top_categories' => array_slice($categories, 0, 5, true),
                'top_countries' => Detection::withoutAllowed()->where('created_at', '>=', $week)->whereNotNull('country')
                    ->selectRaw('country, count(*) as total')->groupBy('country')->orderByDesc('total')->limit(5)
                    ->pluck('total', 'country')->all(),
            ],
            'actions' => collect(Settings::CATEGORIES)->mapWithKeys(fn ($c) => [$c => Settings::action($c)])->all(),
        ];
    }

    private function listIp(array $a): array
    {
        $ip = trim((string) ($a['ip'] ?? ''));
        $plain = explode('/', $ip)[0];
        if (!filter_var($plain, FILTER_VALIDATE_IP)) {
            throw new ToolException('Give a valid IP address or CIDR range.');
        }

        $allow = array_values(array_diff(Settings::strings('ip_whitelist'), [$ip]));
        $block = array_values(array_diff(Settings::strings('ip_blocklist'), [$ip]));
        match ($a['list'] ?? '') {
            'allow' => $allow[] = $ip,
            'block' => $block[] = $ip,
            'none' => null,
            default => throw new ToolException('list must be "allow", "block" or "none".'),
        };

        Settings::save(['ip_whitelist' => $allow, 'ip_blocklist' => $block]);
        Detector::bumpVersion();

        return ['ip' => $ip, 'list' => $a['list'], 'allow_list_size' => count($allow), 'block_list_size' => count($block)];
    }

    private function ip(mixed $value): string
    {
        $ip = trim((string) $value);
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new ToolException('Give a valid IPv4 or IPv6 address.');
        }

        return $ip;
    }
}
