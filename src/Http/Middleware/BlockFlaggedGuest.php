<?php

namespace Xolli\AntiVpn\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/**
 * Before sign-in: the login and password reset pages, OAuth and passkeys. Only for the
 * categories chosen in the settings, because an admin cannot be recognised at this point.
 */
class BlockFlaggedGuest
{
    /** Sign-in routes of the "web" group. The rest of that group is left alone. */
    private const WEB_ROUTES = ['auth/*', 'passkeys/login', 'passkeys/login/*'];

    public function handle(Request $request, Closure $next, string $scope = 'panel'): Response
    {
        if (($scope === 'web' && !$request->is(self::WEB_ROUTES)) || !Settings::bool('check_panel') || $request->user()) {
            return $next($request);
        }

        if (app(Detector::class)->checkGuest(ClientIp::of($request), $request->path())) {
            abort(403, $request->expectsJson() ? trans('anti-vpn::messages.blocked.short') : Settings::blockMessage());
        }

        return $next($request);
    }
}
