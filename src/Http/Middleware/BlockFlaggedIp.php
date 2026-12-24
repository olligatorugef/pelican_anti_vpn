<?php

namespace Xolli\AntiVpn\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/** "app" and "server" panels: a blocked IP is sent to /access-blocked. */
class BlockFlaggedIp
{
    public function handle(Request $request, Closure $next): Response
    {
        if (!Settings::bool('check_panel') || $request->routeIs('filament.app.access-blocked', 'filament.*.auth.logout')) {
            return $next($request);
        }

        $ip = ClientIp::of($request);
        if (!app(Detector::class)->check($request->user(), $ip, 'panel', $request->path())) {
            return $next($request);
        }

        if ($request->expectsJson() || $request->hasHeader('X-Livewire')) {
            abort(403, trans('anti-vpn::messages.blocked.short'));
        }

        return redirect()->route('filament.app.access-blocked');
    }
}
