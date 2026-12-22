<?php

namespace Xolli\AntiVpn\Services;

use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use RuntimeException;
use Throwable;
use Xolli\AntiVpn\Support\Settings;

/**
 * Free IP lists, downloaded to the panel and checked locally: no visitor IP is sent anywhere.
 *   tor        official Tor exit nodes (torproject.org), every hour
 *   vpn        VPN provider ranges (X4BNet lists_vpn), every night
 *   datacenter hosting and cloud ranges (X4BNet lists_vpn), every night
 *   malicious  FireHOL level 1 (attack networks, botnets, spam), every night
 *   countries  per-country ranges (ipdeny.com) for the countries selected in the settings, every night
 *
 * Each list is compiled into sorted, merged ranges (IPv4 as integers, IPv6 as hex strings)
 * searched by bisection, and cached as a PHP file in storage/app/anti-vpn so OPcache keeps it in memory.
 */
class IpLists
{
    public const SOURCES = [
        'tor' => ['url' => 'https://check.torproject.org/torbulkexitlist', 'label' => 'Tor (torproject.org)'],
        'vpn' => ['url' => 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt', 'label' => 'VPN (X4BNet)'],
        'datacenter' => ['url' => 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt', 'label' => 'Datacenter (X4BNet)'],
        'malicious' => ['url' => 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', 'label' => 'FireHOL level 1'],
    ];

    public const COUNTRY_V4 = 'https://www.ipdeny.com/ipblocks/data/aggregated/%s-aggregated.zone';

    public const COUNTRY_V6 = 'https://www.ipdeny.com/ipv6/ipaddresses/aggregated/%s-aggregated.zone';

    /** @var array<string, array|null> */
    private static array $loaded = [];

    public static function dir(): string
    {
        return storage_path('app/anti-vpn');
    }

    /** @return string[] every list name, countries included */
    public static function names(): array
    {
        return [...array_keys(self::SOURCES), 'countries'];
    }

    /** @return array<string, int> list name => number of entries */
    public function refresh(?array $only = null): array
    {
        File::ensureDirectoryExists(self::dir());
        $result = [];

        foreach (self::names() as $name) {
            if ($only !== null && !in_array($name, $only, true)) {
                continue;
            }
            $compiled = $name === 'countries' ? $this->downloadCountries() : $this->downloadList($name);
            if ($compiled === null) {
                File::delete(self::dir() . "/$name.php");
                unset(self::$loaded[$name]);
                $result[$name] = 0;

                continue;
            }
            $compiled['updated_at'] = now()->toIso8601String();
            $this->store($name, $compiled);
            $result[$name] = $compiled['count'];
        }

        return $result;
    }

    private function downloadList(string $name): array
    {
        $response = Http::timeout(60)->retry(2, 2000, throw: false)->get(self::SOURCES[$name]['url']);
        if (!$response->successful()) {
            throw new RuntimeException("$name: HTTP {$response->status()}");
        }
        $compiled = $this->compile($response->body());
        // Safety net: an empty list is almost certainly a download problem, keep the previous one.
        if ($compiled['count'] < 10) {
            throw new RuntimeException("$name: only {$compiled['count']} entries, previous list kept");
        }

        return $compiled;
    }

    /** One compiled range set per selected country, or null when no country is selected. */
    private function downloadCountries(): ?array
    {
        $codes = array_values(array_unique(array_map('strtolower', Settings::strings('countries'))));
        if ($codes === []) {
            return null;
        }

        $out = ['codes' => [], 'count' => 0, 'missing' => []];
        foreach ($codes as $code) {
            if (!preg_match('/^[a-z]{2}$/', $code)) {
                continue;
            }
            $body = '';
            foreach ([self::COUNTRY_V4, self::COUNTRY_V6] as $url) {
                $response = Http::timeout(30)->retry(2, 1000, throw: false)->get(sprintf($url, $code));
                if ($response->successful()) {
                    $body .= "\n" . $response->body();
                }
            }
            $compiled = $this->compile($body);
            if ($compiled['count'] === 0) {
                $out['missing'][] = strtoupper($code);

                continue;
            }
            $out['codes'][strtoupper($code)] = ['v4' => $compiled['v4'], 'v6' => $compiled['v6']];
            $out['count'] += $compiled['count'];
        }

        if ($out['codes'] === []) {
            throw new RuntimeException('countries: no country list could be downloaded, previous list kept');
        }

        return $out;
    }

    private function store(string $name, array $data): void
    {
        $file = self::dir() . "/$name.php";
        File::replace($file, '<?php return ' . var_export($data, true) . ';');
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($file, true);
        }
        unset(self::$loaded[$name]);
    }

    /** @return array{v4: array<int, array{0:int,1:int}>, v6: array<int, array{0:string,1:string}>, count: int} */
    public function compile(string $body): array
    {
        $v4 = [];
        $v6 = [];
        $count = 0;

        foreach (preg_split('/\r?\n/', $body) as $line) {
            $line = trim(preg_replace('/[#;].*$/', '', $line));
            if ($line === '') {
                continue;
            }
            $line = preg_split('/\s+/', $line)[0];
            [$ip, $bits] = array_pad(explode('/', $line, 2), 2, null);

            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $bits = $bits === null ? 32 : $bits;
                if (!ctype_digit((string) $bits) || (int) $bits > 32) {
                    continue;
                }
                $bits = (int) $bits;
                $mask = $bits === 0 ? 0 : (~0 << (32 - $bits)) & 0xFFFFFFFF;
                $start = ip2long($ip) & $mask;
                $v4[] = [$start, $start + (2 ** (32 - $bits)) - 1];
                $count++;
            } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                $bits = $bits === null ? 128 : $bits;
                if (!ctype_digit((string) $bits) || (int) $bits > 128) {
                    continue;
                }
                $v6[] = self::v6Range($ip, (int) $bits);
                $count++;
            }
        }

        return ['v4' => self::merge($v4, true), 'v6' => self::merge($v6, false), 'count' => $count];
    }

    /** @return array{0: string, 1: string} first and last address of an IPv6 network, as 32 hex characters */
    private static function v6Range(string $ip, int $bits): array
    {
        $bytes = inet_pton($ip);
        $start = '';
        $end = '';
        for ($i = 0; $i < 16; $i++) {
            $take = max(0, min(8, $bits - $i * 8));
            $mask = $take === 0 ? 0 : (0xFF << (8 - $take)) & 0xFF;
            $byte = ord($bytes[$i]);
            $start .= chr($byte & $mask);
            $end .= chr(($byte & $mask) | (~$mask & 0xFF));
        }

        return [bin2hex($start), bin2hex($end)];
    }

    private static function merge(array $ranges, bool $numeric): array
    {
        usort($ranges, fn ($a, $b) => $numeric ? $a[0] <=> $b[0] : strcmp($a[0], $b[0]));
        $merged = [];
        foreach ($ranges as $r) {
            $last = count($merged) - 1;
            $touches = $last >= 0 && ($numeric ? $r[0] <= $merged[$last][1] + 1 : strcmp($r[0], $merged[$last][1]) <= 0);
            if ($touches) {
                if ($numeric ? $r[1] > $merged[$last][1] : strcmp($r[1], $merged[$last][1]) > 0) {
                    $merged[$last][1] = $r[1];
                }
            } else {
                $merged[] = $r;
            }
        }

        return $merged;
    }

    private function load(string $name): ?array
    {
        if (array_key_exists($name, self::$loaded)) {
            return self::$loaded[$name];
        }
        $file = self::dir() . "/$name.php";
        try {
            $data = is_file($file) ? require $file : null;
        } catch (Throwable $e) {
            report($e);
            $data = null;
        }

        return self::$loaded[$name] = is_array($data) ? $data : null;
    }

    /** @param array{v4: array, v6: array} $ranges */
    public static function inRanges(array $ranges, string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $needle = ip2long($ip);
            $list = $ranges['v4'] ?? [];
            $cmp = fn ($a, $b) => $a <=> $b;
        } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $needle = bin2hex(inet_pton($ip));
            $list = $ranges['v6'] ?? [];
            // Older list files stored IPv6 as CIDR strings: ignore them until the next refresh.
            if ($list !== [] && !is_array($list[0])) {
                return false;
            }
            $cmp = fn ($a, $b) => strcmp($a, $b);
        } else {
            return false;
        }

        $lo = 0;
        $hi = count($list) - 1;
        while ($lo <= $hi) {
            $mid = intdiv($lo + $hi, 2);
            if ($cmp($needle, $list[$mid][0]) < 0) {
                $hi = $mid - 1;
            } elseif ($cmp($needle, $list[$mid][1]) > 0) {
                $lo = $mid + 1;
            } else {
                return true;
            }
        }

        return false;
    }

    public function contains(string $name, string $ip): bool
    {
        $list = $this->load($name);

        return $list !== null && self::inRanges($list, $ip);
    }

    /** @return string[] categories found in the enabled lists */
    public function lookup(string $ip): array
    {
        $found = [];
        foreach (array_keys(self::SOURCES) as $name) {
            if (Settings::bool('list_' . $name) && $this->contains($name, $ip)) {
                $found[] = $name;
            }
        }

        return $found;
    }

    /** Country of the IP among the downloaded countries, or null. */
    public function country(string $ip): ?string
    {
        foreach ($this->load('countries')['codes'] ?? [] as $code => $ranges) {
            if (self::inRanges($ranges, $ip)) {
                return $code;
            }
        }

        return null;
    }

    /** @return string[] country codes currently downloaded */
    public function loadedCountries(): array
    {
        return array_keys($this->load('countries')['codes'] ?? []);
    }

    /** @return array<string, array{count: int|null, updated_at: string|null}> */
    public function status(): array
    {
        $out = [];
        foreach (self::names() as $name) {
            $list = $this->load($name);
            $out[$name] = ['count' => $list['count'] ?? null, 'updated_at' => $list['updated_at'] ?? null, 'missing' => $list['missing'] ?? []];
        }

        return $out;
    }
}
