<?php

namespace Xolli\AntiVpn\Http\Middleware;

use App\Exceptions\Http\HttpForbiddenException;
use App\Models\User;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/**
 * "client-api" and "daemon" route groups.
 *  - Client API: the caller's IP.
 *  - SFTP (/api/remote/sftp/auth): Wings sends the SFTP client's IP in the "ip" field.
 * Every other Wings call is left alone.
 */
class BlockFlaggedIpApi
{
    public function handle(Request $request, Closure $next): Response
    {
        if ($request->is('api/remote/sftp/auth')) {
            $ip = (string) $request->input('ip', '');
            if (Settings::bool('check_sftp') && filter_var($ip, FILTER_VALIDATE_IP)) {
                $user = $this->sftpUser((string) $request->input('username', ''));
                if (app(Detector::class)->check($user, $ip, 'sftp')) {
                    throw new HttpForbiddenException(trans('anti-vpn::messages.blocked.short'));
                }
            }

            return $next($request);
        }

        if ($request->is('api/remote/*')) {
            return $next($request);
        }

        if (Settings::bool('check_api') && app(Detector::class)->check($request->user(), ClientIp::of($request), 'api', $request->path())) {
            throw new HttpForbiddenException(trans('anti-vpn::messages.blocked.short'));
        }

        return $next($request);
    }

    /** SFTP usernames look like "username.server". */
    private function sftpUser(string $value): ?User
    {
        $parts = explode('.', strrev($value), 2);
        $username = strrev($parts[1] ?? '');

        return $username === '' ? null : User::where('username', str($username)->lower()->trim())->first();
    }
}
