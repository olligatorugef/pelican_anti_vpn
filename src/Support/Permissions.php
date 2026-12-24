<?php

namespace Xolli\AntiVpn\Support;

use App\Models\Role;
use App\Models\User;

/**
 * Admin role permissions of the plugin, shown in Admin → Roles next to the panel's own.
 * Root admins always have them.
 */
final class Permissions
{
    public const MODEL = 'antiVpn';

    /** See the detections log and its statistics. */
    public const VIEW = 'view antiVpn';

    /** Allow or block an IP, re-check it, delete detections. */
    public const MANAGE = 'manage antiVpn';

    /** Change the settings, API keys and Discord webhook included. */
    public const SETTINGS = 'settings antiVpn';

    public static function register(): void
    {
        Role::registerCustomPermissions([self::MODEL => ['view', 'manage', 'settings']]);
        Role::registerCustomModelIcon(self::MODEL, 'tabler-shield-lock');
    }

    public static function can(?User $user, string $permission): bool
    {
        if (!$user) {
            return false;
        }

        // Managing or configuring without seeing the log would make little sense.
        return $user->can($permission) && ($permission === self::VIEW || $permission === self::SETTINGS || $user->can(self::VIEW));
    }
}
