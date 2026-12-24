<?php

namespace Xolli\AntiVpn\Support;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * The visitor's IP, with Tor visitors that arrive through Cloudflare.
 *
 * With Onion Routing, Cloudflare serves the site inside the Tor network: there is no exit
 * node, and the visitor gets an address of a Cloudflare range reserved for this. That range
 * is also part of Cloudflare's published proxies, so Laravel can skip it as a proxy.
 */
final class ClientIp
{
    /** @see https://blog.cloudflare.com/cloudflare-onion-service/ */
    public const CLOUDFLARE_TOR = '2405:8100:8000::/48';

    public static function of(Request $request): string
    {
        $cloudflare = trim((string) $request->headers->get('CF-Connecting-IP'));
        if ($cloudflare !== '' && $request->isFromTrustedProxy() && self::isCloudflareTor($cloudflare)) {
            return $cloudflare;
        }

        return (string) $request->ip();
    }

    public static function isCloudflareTor(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false && IpUtils::checkIp($ip, self::CLOUDFLARE_TOR);
    }

    /** Cloudflare marks every Tor visitor with the country "T1". Only trusted for the current visitor. */
    public static function markedAsTor(Request $request, string $ip): bool
    {
        return strtoupper((string) $request->headers->get('CF-IPCountry')) === 'T1'
            && $request->isFromTrustedProxy()
            && $ip === self::of($request);
    }
}
