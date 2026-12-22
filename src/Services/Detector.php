<?php

namespace Xolli\AntiVpn\Services;

use App\Models\User;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\IpUtils;
use Throwable;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/**
 * Analyses an IP (local lists, optional external services, result cached) and decides
 * whether to allow it, log it or block it, from the action set for each category.
 */
class Detector
{
    public function __construct(private readonly IpLists $lists, private readonly Notifier $notifier) {}

    /** @return array{categories: string[], sources: array<string, mixed>, country: ?string} */
    public function analyze(string $ip, bool $fresh = false): array
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return ['categories' => [], 'sources' => ['note' => 'private or reserved IP'], 'country' => null];
        }

        $key = 'anti-vpn:ip:' . Cache::get('anti-vpn:version', 0) . ':' . $ip;
        if ($fresh) {
            Cache::forget($key);
        }

        $result = Cache::get($key);
        if (!is_array($result)) {
            $result = $this->lookup($ip);
            // A failed external lookup is only kept for a few minutes, so it is retried soon.
            $ttl = empty($result['errors']) ? now()->addHours(max(1, Settings::int('cache_hours'))) : now()->addMinutes(10);
            unset($result['errors']);
            Cache::put($key, $result, $ttl);
        }

        // Tor visitors through Cloudflare never use an exit node, so the Tor list misses them.
        if (Settings::bool('list_tor') && (ClientIp::isCloudflareTor($ip) || ClientIp::markedAsTor(request(), $ip))) {
            $result['categories'][] = 'tor';
            $result['sources']['cloudflare'] = 'tor';
        }

        // The manual blocklist is checked outside the cache so changes apply at once.
        $blocklist = Settings::strings('ip_blocklist');
        if ($blocklist !== [] && IpUtils::checkIp($ip, $blocklist)) {
            $result['categories'][] = 'custom';
            $result['sources']['blocklist'] = true;
        }
        $result['categories'] = array_values(array_unique($result['categories']));

        return $result;
    }

    private function lookup(string $ip): array
    {
        $categories = [];
        $sources = [];
        $errors = false;
        $country = null;

        foreach ($this->lists->lookup($ip) as $category) {
            $categories[] = $category;
            $sources['lists'][] = $category;
        }

        if (Settings::bool('proxycheck_enabled')) {
            try {
                $query = ['vpn' => 1, 'risk' => 1, 'asn' => 1];
                if (Settings::get('proxycheck_key')) {
                    $query['key'] = Settings::get('proxycheck_key');
                }
                // Read the key directly: json($ip) would treat the dots of an IPv4 address as a path.
                $data = Http::timeout(4)->get('https://proxycheck.io/v2/' . $ip, $query)->json()[$ip] ?? null;
                if (is_array($data)) {
                    $sources['proxycheck'] = array_filter([
                        'proxy' => $data['proxy'] ?? null,
                        'type' => $data['type'] ?? null,
                        'risk' => $data['risk'] ?? null,
                        'provider' => $data['provider'] ?? null,
                        'asn' => $data['asn'] ?? null,
                    ], fn ($v) => $v !== null);
                    $country = isset($data['isocode']) ? strtoupper((string) $data['isocode']) : null;
                    if (($data['proxy'] ?? 'no') === 'yes') {
                        $type = strtoupper((string) ($data['type'] ?? ''));
                        $categories[] = match ($type) {
                            'VPN' => 'vpn',
                            'TOR' => 'tor',
                            default => 'proxy',
                        };
                    }
                    if (strcasecmp((string) ($data['type'] ?? ''), 'Hosting') === 0) {
                        $categories[] = 'datacenter';
                    }
                } else {
                    $errors = true;
                    $sources['proxycheck'] = 'no answer';
                }
            } catch (Throwable $e) {
                $errors = true;
                $sources['proxycheck'] = 'error: ' . $e->getMessage();
            }
        }

        if (Settings::bool('vpndetection_enabled') && Settings::get('vpndetection_key')) {
            try {
                $data = Http::timeout(4)->acceptJson()->withToken(Settings::get('vpndetection_key'))
                    ->get('https://api.vpndetection.io/' . $ip)->json();
                if (is_array($data) && !isset($data['error'])) {
                    // The proxy and hosting flags are only in a paid plan's answer.
                    $proxy = !empty($data['is_pubproxy']) || !empty($data['is_resproxy']) || !empty($data['is_dcproxy'])
                        || !empty($data['is_mobproxy']) || !empty($data['is_ispproxy']);
                    $sources['vpndetection'] = array_filter([
                        'vpn' => $data['is_vpn'] ?? 'unknown',
                        'tor' => $data['is_tor'] ?? null,
                        'relay' => $data['is_relay'] ?? null,
                        'proxy' => $proxy ?: null,
                        'hosting' => $data['is_hosting'] ?? null,
                        'asn' => isset($data['asn']['asn']) ? 'AS' . $data['asn']['asn'] : null,
                    ], fn ($v) => $v !== null);
                    if (!empty($data['location']['country'])) {
                        $country ??= strtoupper((string) $data['location']['country']);
                    }
                    if (!empty($data['is_vpn'])) {
                        $categories[] = 'vpn';
                    }
                    if (!empty($data['is_tor'])) {
                        $categories[] = 'tor';
                    }
                    if ($proxy) {
                        $categories[] = 'proxy';
                    }
                    if (!empty($data['is_hosting'])) {
                        $categories[] = 'datacenter';
                    }
                    // An answer without the flag is unknown, not clean, so it is retried soon.
                    if (!isset($data['is_vpn'])) {
                        $errors = true;
                    }
                } else {
                    $errors = true;
                    $sources['vpndetection'] = isset($data['error']) ? 'error: ' . $data['error'] : 'no answer';
                }
            } catch (Throwable $e) {
                $errors = true;
                $sources['vpndetection'] = 'error: ' . $e->getMessage();
            }
        }

        if (Settings::bool('abuseipdb_enabled') && Settings::get('abuseipdb_key')) {
            try {
                $data = Http::timeout(4)->withHeaders(['Key' => Settings::get('abuseipdb_key'), 'Accept' => 'application/json'])
                    ->get('https://api.abuseipdb.com/api/v2/check', ['ipAddress' => $ip, 'maxAgeInDays' => 90])
                    ->json('data');
                if (is_array($data)) {
                    $score = (int) ($data['abuseConfidenceScore'] ?? 0);
                    $sources['abuseipdb'] = ['score' => $score, 'usage' => $data['usageType'] ?? null, 'tor' => $data['isTor'] ?? null];
                    $country ??= isset($data['countryCode']) ? strtoupper((string) $data['countryCode']) : null;
                    if ($score >= Settings::int('abuseipdb_threshold')) {
                        $categories[] = 'malicious';
                    }
                    if (!empty($data['isTor'])) {
                        $categories[] = 'tor';
                    }
                    if (str_contains((string) ($data['usageType'] ?? ''), 'Data Center')) {
                        $categories[] = 'datacenter';
                    }
                } else {
                    $errors = true;
                    $sources['abuseipdb'] = 'no answer';
                }
            } catch (Throwable $e) {
                $errors = true;
                $sources['abuseipdb'] = 'error: ' . $e->getMessage();
            }
        }

        // Countries: ipdeny.com ranges downloaded for the selected countries.
        $loaded = $this->lists->loadedCountries();
        if ($loaded !== []) {
            $match = $this->lists->country($ip);
            $country = $match ?? $country;
            // "Allow only": while an allowed country has no list at all, an unknown IP may belong
            // to it, so nobody is flagged rather than locking its users out.
            $flagged = Settings::get('country_mode') === 'allow'
                ? $match === null && $this->lists->missingCountries() === []
                : $match !== null;
            if ($flagged) {
                $categories[] = 'country';
                $sources['country'] = $match ?? ('not in ' . implode(',', $loaded));
            }
        }

        return ['categories' => array_values(array_unique($categories)), 'sources' => $sources, 'country' => $country, 'errors' => $errors];
    }

    /** Invalidates every cached IP result without touching the rest of the panel cache. */
    public static function bumpVersion(): void
    {
        Cache::forever('anti-vpn:version', (int) Cache::get('anti-vpn:version', 0) + 1);
    }

    public function isWhitelisted(string $ip): bool
    {
        $whitelist = Settings::strings('ip_whitelist');

        return $whitelist !== [] && IpUtils::checkIp($ip, $whitelist);
    }

    public function isExempt(?User $user, string $ip): bool
    {
        if ($this->isWhitelisted($ip)) {
            return true;
        }
        if ($user && Settings::bool('exempt_admins') && $user->isAdmin()) {
            return true;
        }

        return $user && in_array($user->id, Settings::ids('exempt_user_ids'), true);
    }

    /**
     * @return array{action: string, categories: string[], sources: array, country: ?string, exempt: bool}
     *   action: allow | log | block
     */
    public function evaluate(?User $user, string $ip): array
    {
        if (!Settings::bool('enabled')) {
            return ['action' => 'allow', 'categories' => [], 'sources' => [], 'country' => null, 'exempt' => false];
        }

        $result = $this->analyze($ip);
        if ($this->isWhitelisted($ip)) {
            // Allowed on purpose: neither blocked, logged nor sent to Discord.
            return ['action' => 'allow', 'categories' => $result['categories'], 'sources' => $result['sources'], 'country' => $result['country'] ?? null, 'exempt' => true];
        }
        $action = 'allow';
        foreach ($result['categories'] as $category) {
            $a = Settings::action($category);
            if ($a === 'block') {
                $action = 'block';
            } elseif ($a === 'log' && $action === 'allow') {
                $action = 'log';
            }
        }

        $exempt = $action !== 'allow' && $this->isExempt($user, $ip);
        if ($action === 'block' && ($exempt || Settings::blockingDisabled())) {
            $action = 'log';
        }

        return ['action' => $action, 'categories' => $result['categories'], 'sources' => $result['sources'], 'country' => $result['country'] ?? null, 'exempt' => $exempt];
    }

    /** Evaluates and logs (at most one row per IP/user/context/action per hour). Returns true when the request must be blocked. */
    public function check(?User $user, string $ip, string $context, ?string $path = null): bool
    {
        try {
            $decision = $this->evaluate($user, $ip);
        } catch (Throwable $e) {
            report($e);

            return false; // fail open: a broken lookup never locks people out
        }

        if ($decision['action'] === 'allow') {
            return false;
        }

        $this->log($user, $ip, $decision, $context, $path);

        return $decision['action'] === 'block';
    }

    /** Before sign-in: only the categories set to "block" and chosen for the sign-in page. */
    public function checkGuest(string $ip, ?string $path = null): bool
    {
        try {
            $chosen = array_filter(Settings::strings('block_before_login'), fn (string $category) => Settings::action($category) === 'block');
            if ($chosen === []) {
                return false;
            }
            $decision = $this->evaluate(null, $ip);
        } catch (Throwable $e) {
            report($e);

            return false;
        }

        if ($decision['action'] !== 'block' || array_intersect($chosen, $decision['categories']) === []) {
            return false;
        }
        $this->log(null, $ip, $decision, 'login', $path);

        return true;
    }

    private function log(?User $user, string $ip, array $decision, string $context, ?string $path): void
    {
        $action = $decision['action'] === 'block' ? 'blocked' : 'logged';
        $dedupe = 'anti-vpn:logged:' . md5("$ip|{$user?->id}|$context|$action");
        if (Cache::add($dedupe, 1, now()->addHour())) {
            $sources = $decision['sources'] + ($decision['exempt'] ? ['exempt' => true] : []);
            $this->record($user, $ip, $decision['categories'], $sources, $action, $context, $path, $decision['country']);
        }
    }

    public function record(?User $user, string $ip, array $categories, array $sources, string $action, string $context, ?string $path, ?string $country = null): void
    {
        Log::info("[anti-vpn] $action $context $ip " . implode(',', $categories), ['user_id' => $user?->id]);
        try {
            DB::table('anti_vpn_detections')->insert([
                'ip' => $ip,
                'user_id' => $user?->id,
                'username' => $user?->username,
                'categories' => json_encode($categories),
                'country' => $country,
                'sources' => json_encode($sources),
                'action' => $action,
                'context' => $context,
                'path' => $path ? mb_substr($path, 0, 250) : null,
                'created_at' => now(),
            ]);
        } catch (Throwable $e) {
            report($e);
        }

        $this->notifier->detection($user, $ip, $categories, $action, $context, $country);
    }
}
