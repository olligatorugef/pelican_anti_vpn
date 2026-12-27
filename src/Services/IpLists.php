<?php

namespace Xolli\AntiVpn\Services;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use RuntimeException;
use Throwable;
use Xolli\AntiVpn\Support\Settings;

/**
 * IP ranges are downloaded and checked locally; visitor IPs are never sent to list providers.
 * Compiled ranges are stored as JSON (never executable PHP) and searched by bisection.
 *
 * VPN and datacenter feeds include both address families. Country feeds also include IPv4
 * and IPv6. Tor and FireHOL are parsed for both families when their feeds provide them.
 */
class IpLists
{
    public const SOURCES = [
        'tor' => [
            'urls' => ['https://check.torproject.org/torbulkexitlist'],
            'label' => 'Tor (torproject.org)',
        ],
        'vpn' => [
            'urls' => [
                'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt',
                'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt',
            ],
            'label' => 'VPN (X4BNet)',
        ],
        'datacenter' => [
            'urls' => [
                'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt',
                'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt',
            ],
            'label' => 'Datacenter (X4BNet)',
        ],
        'malicious' => [
            'urls' => ['https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'],
            'label' => 'FireHOL level 1',
        ],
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

    /** @return array<string, int> list name => number of source entries */
    public function refresh(?array $only = null): array
    {
        File::ensureDirectoryExists(self::dir());
        $result = [];

        foreach (self::names() as $name) {
            if ($only !== null && !in_array($name, $only, true)) {
                continue;
            }

            // No selected countries is an intentional configuration change, not a feed failure.
            if ($name === 'countries' && Settings::strings('countries') === []) {
                File::delete(self::dir() . '/countries.json');
                unset(self::$loaded['countries']);
                $result[$name] = 0;

                continue;
            }

            // Any exception leaves the last successfully stored JSON file untouched.
            $compiled = $name === 'countries' ? $this->downloadCountries() : $this->downloadList($name);
            $compiled['updated_at'] ??= now()->toIso8601String();
            $this->store($name, $compiled);
            $result[$name] = $compiled['count'];
        }

        return $result;
    }

    private function downloadList(string $name): array
    {
        $body = '';
        foreach (self::SOURCES[$name]['urls'] as $url) {
            $response = Http::timeout(60)->retry(2, 2000, throw: false)->get($url);
            if (!$response->successful()) {
                throw new RuntimeException("$name: HTTP {$response->status()} from $url; previous list kept");
            }
            if (trim($response->body()) === '') {
                throw new RuntimeException("$name: empty response from $url; previous list kept");
            }
            $body .= "\n" . $response->body();
        }

        $compiled = $this->compile($body);
        if ($compiled['count'] < 10) {
            throw new RuntimeException("$name: only {$compiled['count']} valid entries; previous list kept");
        }

        return $compiled;
    }

    /**
     * Ranges of every selected country. Each country keeps its own last good copy, so a failed
     * download never removes it from the filter and never holds back the other countries.
     */
    private function downloadCountries(): array
    {
        $codes = array_values(array_unique(array_map('strtoupper', Settings::strings('countries'))));
        $previous = $this->load('countries') ?? [];
        $out = ['codes' => [], 'count' => 0, 'missing' => [], 'stale' => []];
        $downloaded = false;

        foreach ($codes as $code) {
            if (!preg_match('/^[A-Z]{2}$/', $code)) {
                continue;
            }

            $ranges = [];
            foreach (['v4' => self::COUNTRY_V4, 'v6' => self::COUNTRY_V6] as $family => $template) {
                $ranges[$family] = $this->downloadCountry(sprintf($template, strtolower($code)), $family);
                if ($ranges[$family] !== null) {
                    $downloaded = true;

                    continue;
                }
                $ranges[$family] = $previous['codes'][$code][$family] ?? [];
                if ($ranges[$family] !== []) {
                    $out['stale'][$code] = $code;
                }
            }

            if ($ranges['v4'] === [] && $ranges['v6'] === []) {
                $out['missing'][] = $code;

                continue;
            }
            $out['codes'][$code] = $ranges;
            $out['count'] += count($ranges['v4']) + count($ranges['v6']);
        }
        $out['stale'] = array_values($out['stale']);

        if ($out['stale'] !== [] || $out['missing'] !== []) {
            Log::warning('[anti-vpn] country lists: last good copy kept for [' . implode(', ', $out['stale']) . '], no list for [' . implode(', ', $out['missing']) . ']');
        }
        if (!$downloaded && isset($previous['updated_at'])) {
            $out['updated_at'] = $previous['updated_at'];
        }

        return $out;
    }

    /** @return array<int, array>|null the ranges, or null when the download failed or holds no range */
    private function downloadCountry(string $url, string $family): ?array
    {
        try {
            $response = Http::timeout(30)->retry(2, 1000, throw: false)->get($url);
        } catch (ConnectionException) {
            return null;
        }
        $ranges = $response->successful() ? $this->compile($response->body())[$family] : [];

        return $ranges === [] ? null : $ranges;
    }

    private function store(string $name, array $data): void
    {
        try {
            $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\JsonException $e) {
            throw new RuntimeException("$name: could not encode the downloaded list; previous list kept", 0, $e);
        }

        $file = self::dir() . "/$name.json";
        File::replace($file, $json . PHP_EOL);
        unset(self::$loaded[$name]);

        // Remove the old executable cache only after the replacement JSON is safely written.
        File::delete(self::dir() . "/$name.php");
    }

    /** @return array{v4: array<int, array{0:int,1:int}>, v6: array<int, array{0:string,1:string}>, count: int} */
    public function compile(string $body): array
    {
        $v4 = [];
        $v6 = [];
        $count = 0;

        foreach (preg_split('/\\r?\\n/', $body) as $line) {
            $line = trim(preg_replace('/[#;].*$/', '', $line) ?? '');
            if ($line === '') {
                continue;
            }
            $line = preg_split('/\\s+/', $line)[0];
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
        foreach ($ranges as $range) {
            $last = count($merged) - 1;
            $touches = $last >= 0 && ($numeric
                ? $range[0] <= $merged[$last][1] + 1
                : strcmp($range[0], $merged[$last][1]) <= 0);

            if ($touches) {
                if ($numeric ? $range[1] > $merged[$last][1] : strcmp($range[1], $merged[$last][1]) > 0) {
                    $merged[$last][1] = $range[1];
                }
            } else {
                $merged[] = $range;
            }
        }

        return $merged;
    }

    private function load(string $name): ?array
    {
        if (array_key_exists($name, self::$loaded)) {
            return self::$loaded[$name];
        }

        $file = self::dir() . "/$name.json";
        try {
            $data = is_file($file)
                ? json_decode(File::get($file), true, 512, JSON_THROW_ON_ERROR)
                : null;
        } catch (Throwable $e) {
            report($e);
            $data = null;
        }

        // Old .php cache files are deliberately never included or evaluated.
        // A successful refresh writes JSON and then removes the obsolete cache.
        return self::$loaded[$name] = is_array($data) ? $data : null;
    }

    /** @param array{v4: array, v6: array} $ranges */
    public static function inRanges(array $ranges, string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $needle = ip2long($ip);
            $list = $ranges['v4'] ?? [];
            $compare = fn ($a, $b) => $a <=> $b;
        } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $needle = bin2hex(inet_pton($ip));
            $list = $ranges['v6'] ?? [];
            $compare = fn ($a, $b) => strcmp($a, $b);
        } else {
            return false;
        }

        $low = 0;
        $high = count($list) - 1;
        while ($low <= $high) {
            $middle = intdiv($low + $high, 2);
            if ($compare($needle, $list[$middle][0]) < 0) {
                $high = $middle - 1;
            } elseif ($compare($needle, $list[$middle][1]) > 0) {
                $low = $middle + 1;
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

    /** @return string[] selected countries without any list, not even an older copy */
    public function missingCountries(): array
    {
        return array_values(array_diff(array_map('strtoupper', Settings::strings('countries')), $this->loadedCountries()));
    }

    /** @return array<string, array{count: int|null, updated_at: string|null, missing: string[], stale: string[]}> */
    public function status(): array
    {
        $out = [];
        foreach (self::names() as $name) {
            $list = $this->load($name);
            $out[$name] = [
                'count' => $list['count'] ?? null,
                'updated_at' => $list['updated_at'] ?? null,
                'missing' => $list['missing'] ?? [],
                'stale' => $list['stale'] ?? [],
            ];
        }

        return $out;
    }
}
