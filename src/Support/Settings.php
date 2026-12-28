<?php

namespace Xolli\AntiVpn\Support;

use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Throwable;

/**
 * Plugin settings, stored as key/value rows in anti_vpn_settings.
 * API keys and the Discord webhook are encrypted with the panel's APP_KEY.
 */
class Settings
{
    /** Every category an IP can be flagged with. */
    public const CATEGORIES = ['tor', 'vpn', 'proxy', 'datacenter', 'malicious', 'country', 'custom'];

    public const DEFAULTS = [
        'enabled' => true,
        // off | log | block. Everything only logs by default, except the manual blocklist.
        'action_tor' => 'log',
        'action_vpn' => 'log',
        'action_proxy' => 'log',
        'action_datacenter' => 'log',
        'action_malicious' => 'log',
        'action_country' => 'log',
        'action_custom' => 'block',
        'block_before_login' => [], // categories also blocked on the sign-in page
        'check_panel' => true,
        'check_api' => true,
        'check_sftp' => true,
        'exempt_admins' => true,
        'exempt_user_ids' => [],
        'ip_whitelist' => [],
        'ip_blocklist' => [],
        'country_mode' => 'deny', // deny: flag the listed countries · allow: flag every other country
        'countries' => [],
        'list_tor' => true,
        'list_vpn' => true,
        'list_datacenter' => true,
        'list_malicious' => true,
        'proxycheck_enabled' => false,
        'proxycheck_key' => '',
        'vpndetection_enabled' => false,
        'vpndetection_key' => '',
        'abuseipdb_enabled' => false,
        'abuseipdb_key' => '',
        'abuseipdb_threshold' => 75,
        'cache_hours' => 6,
        'retention_days' => 90,
        'discord_enabled' => false,
        'discord_webhook' => '',
        'discord_events' => 'blocked', // blocked | all
        'block_message' => '', // empty: translated default message
    ];

    public const SECRET = ['proxycheck_key', 'vpndetection_key', 'abuseipdb_key', 'discord_webhook'];

    private static ?array $cache = null;

    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }
        $values = self::DEFAULTS;
        try {
            if (Schema::hasTable('anti_vpn_settings')) {
                foreach (DB::table('anti_vpn_settings')->get() as $row) {
                    if (!array_key_exists($row->key, self::DEFAULTS)) {
                        continue;
                    }
                    $value = json_decode((string) $row->value, true);
                    if (in_array($row->key, self::SECRET, true) && is_string($value) && $value !== '') {
                        try {
                            $value = Crypt::decryptString($value);
                        } catch (Throwable) {
                            $value = '';
                        }
                    }
                    $values[$row->key] = $value;
                }
            }
        } catch (Throwable $e) {
            report($e);
        }

        return self::$cache = $values;
    }

    public static function get(string $key): mixed
    {
        return self::all()[$key] ?? self::DEFAULTS[$key] ?? null;
    }

    public static function bool(string $key): bool
    {
        return (bool) self::get($key);
    }

    public static function int(string $key): int
    {
        return (int) self::get($key);
    }

    /** @return string[] */
    public static function strings(string $key): array
    {
        return array_values(array_filter(array_map(fn ($v) => trim((string) $v), (array) self::get($key)), fn ($v) => $v !== ''));
    }

    /** @return int[] */
    public static function ids(string $key): array
    {
        return array_values(array_map('intval', array_filter((array) self::get($key), fn ($v) => $v !== null && $v !== '')));
    }

    public static function action(string $category): string
    {
        $action = (string) self::get('action_' . $category);

        return in_array($action, ['off', 'log', 'block'], true) ? $action : 'log';
    }

    public static function blockingDisabled(): bool
    {
        return (bool) config('anti-vpn.disable_blocking', false);
    }

    public static function blockMessage(): string
    {
        $message = trim((string) self::get('block_message'));

        return $message !== '' ? $message : trans('anti-vpn::messages.blocked.default_message');
    }

    public static function label(string $category): string
    {
        $key = 'anti-vpn::messages.categories.' . $category;
        $label = trans($key);

        return $label === $key ? $category : $label;
    }

    public static function save(array $data): void
    {
        foreach ($data as $key => $value) {
            if (!array_key_exists($key, self::DEFAULTS)) {
                continue;
            }
            if (in_array($key, self::SECRET, true)) {
                if ($value === null || $value === '') {
                    continue; // empty field: keep the stored secret
                }
                $value = Crypt::encryptString((string) $value);
            }
            DB::table('anti_vpn_settings')->updateOrInsert(['key' => $key], ['value' => json_encode($value), 'updated_at' => now(), 'created_at' => now()]);
        }
        self::$cache = null;
    }

    public static function forget(string $key): void
    {
        DB::table('anti_vpn_settings')->where('key', $key)->delete();
        self::$cache = null;
    }

    public static function flush(): void
    {
        self::$cache = null;
    }
}
