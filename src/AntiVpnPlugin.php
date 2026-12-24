<?php

namespace Xolli\AntiVpn;

use Filament\Contracts\Plugin;
use Filament\Panel;
use Illuminate\Support\Facades\Route;
use Xolli\AntiVpn\Filament\Pages\AccessBlocked;
use Xolli\AntiVpn\Http\Middleware\BlockFlaggedGuest;
use Xolli\AntiVpn\Http\Middleware\BlockFlaggedIp;

class AntiVpnPlugin implements Plugin
{
    public function getId(): string
    {
        return 'anti-vpn';
    }

    public function register(Panel $panel): void
    {
        if ($panel->getId() === 'admin') {
            $panel->discoverResources(plugin_path($this->getId(), 'src/Filament/Admin/Resources'), 'Xolli\\AntiVpn\\Filament\\Admin\\Resources');
            $panel->discoverPages(plugin_path($this->getId(), 'src/Filament/Admin/Pages'), 'Xolli\\AntiVpn\\Filament\\Admin\\Pages');
        }

        // Sign-in pages, when chosen in the settings.
        $panel->middleware([BlockFlaggedGuest::class], isPersistent: true);

        if (in_array($panel->getId(), ['app', 'server'], true)) {
            // Persistent: also covers Livewire actions of a page that is already open.
            $panel->authMiddleware([BlockFlaggedIp::class], isPersistent: true);
        }

        if ($panel->getId() === 'app') {
            $panel->authenticatedRoutes(fn () => Route::get('/access-blocked', AccessBlocked::class)->name('access-blocked'));
        }
    }

    public function boot(Panel $panel): void {}
}
