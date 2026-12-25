<?php

namespace Xolli\\AntiVpn\\Services;

use Illuminate\\Support\\Facades\\File;
use Illuminate\\Support\\Facades\\Http;
use RuntimeException;
use Throwable;
use Xolli\\AntiVpn\\Support\\Settings;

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
            $compiled['updated_at'] = now()->toIso8601String();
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
            $body .= "\\n" . $response->body();
        }

        $compiled = $this->compile($body);
        if ($compiled['count'] < 10) {
            throw new RuntimeException("$name: only {$compiled['count']} valid entries; previous list kept");
        }

        return $compiled;
    }

    /** Download a complete snapshot for every selected country, or preserve the previous snapshot. */
    private function downloadCountries(): array
    {
        $codes = array_values(array_unique(array_map('strtolower', Settings::strings('countries'))));
        if ($codes === []) {
            return ['codes' => [], 'count' => 0, 'missing' => []];
        }

        $out = ['codes' => [], 'count' => 0, 'missing' => []];
        foreach ($codes as $code) {
            if (!preg_match('/^[a-z]{2}$/', $code)) {
                throw new RuntimeException("countries: invalid country code '$code'; previous list kept");
            }

            $body = '';
            foreach ([self::COUNTRY_V4, self::COUNTRY_V6] as $template) {
                $url = sprintf($template, $code);
                $response = Http::timeout(30)->retry(2, 1000, throw: false)->get($url);
                if (!$response->successful()) {
                    throw new RuntimeException("countries: HTTP {$response->status()} for " . strtoupper($code) . "; previous list kept");
                }
                $body .= "\\n" . $response->body();
            }

            $compiled = $this->compile($body);
            if ($compiled['count'] === 0) {
                throw new RuntimeException('countries: no valid ranges for ' . strtoupper($code) . '; previous list kept');
            }

            $out['codes'][strtoupper($code)] = ['v4' => $compiled['v4'], 'v6' => $compiled['v6']];
            $out['count'] += $compiled['count'];
        }

        return $out;
    }

    private function store(string $name, array $data): void
    {
        try {
            $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        } catch (\\JsonException $e) {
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
            if (is_file($file)) {
                $data = json_decode(File::get($file), true, 512, JSON_THROW_ON_ERROR);
            } else {
                // One-time, non-executing migration of cache files created by older plugin versions.
                $legacy = self::dir() . "/$name.php";
                $data = is_file($legacy) ? $this->decodeLegacyExport(File::get($legacy)) : null;
                if (is_array($data)) {
                    $this->store($name, $data);
                }
            }
        } catch (Throwable $e) {
            report($e);
            $data = null;
        }

        return self::$loaded[$name] = is_array($data) ? $data : null;
    }

    /**
     * Parse the restricted var_export() grammar used by legacy cache files.
     * This deliberately never includes/evaluates the old PHP file.
     */
    private function decodeLegacyExport(string $source): ?array
    {
        $tokens = array_values(array_filter(token_get_all($source), static function ($token) {
            return !is_array($token) || !in_array($token[0], [
                T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT,
            ], true);
        }));
        $index = 0;
        $next = static function () use (&$tokens, &$index) {
            return $tokens[$index] ?? null;
        };
        $take = static function () use (&$tokens, &$index) {
            return $tokens[$index++] ?? null;
        };
        $value = null;
        $value = function () use (&$value, $next, $take): mixed {
            $token = $take();
            if ($token === null) {
                throw new RuntimeException('Unexpected end of legacy cache.');
            }
            $id = is_array($token) ? $token[0] : null;
            $text = is_array($token) ? $token[1] : $token;

            if ($id === T_ARRAY || $text === '[') {
                $open = $text === '[' ? '[' : $take();
                $close = $open === '[' ? ']' : ')';
                $out = [];
                while (($peek = $next()) !== $close) {
                    if ($peek === null) {
                        throw new RuntimeException('Unclosed legacy cache array.');
                    }
                    $first = $value();
                    if ($next() === '=>') {
                        $take();
                        $out[$first] = $value();
                    } else {
                        $out[] = $first;
                    }
                    if ($next() === ',') {
                        $take();
                    } elseif ($next() !== $close) {
                        throw new RuntimeException('Invalid legacy cache array separator.');
                    }
                }
                $take();

                return $out;
            }

            if ($id === T_CONSTANT_ENCAPSED_STRING) {
                $quote = $text[0];
                $inner = substr($text, 1, -1);

                return $quote === "'"
                    ? str_replace(["\\\\", "\\'"], ["\\", "'"], $inner)
                    : stripcslashes($inner);
            }
            if ($id === T_LNUMBER || $id === T_DNUMBER) {
                return str_contains(strtolower($text), ['.', 'e']) ? (float) $text : (int) $text;
            }
            if ($id === T_STRING) {
                return match (strtolower($text)) {
                    'null' => null,
                    'true' => true,
                    'false' => false,
                    default => throw new RuntimeException('Unsupported legacy cache value.'),
                };
            }

            throw new RuntimeException('Unsupported legacy cache token.');
        };

        // var_export() output is exactly: return array (...);.
        $return = $take();
        if (!is_array($return) || $return[0] !== T_RETURN) {
            return null;
        }
        $data = $value();

        return is_array($data) ? $data : null;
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

    /** @return array<string, array{count: int|null, updated_at: string|null}> */
    public function status(): array
    {
        $out = [];
        foreach (self::names() as $name) {
            $list = $this->load($name);
            $out[$name] = [
                'count' => $list['count'] ?? null,
                'updated_at' => $list['updated_at'] ?? null,
                'missing' => $list['missing'] ?? [],
            ];
        }

        return $out;
    }
}
