# Anti-VPN

![Anti-VPN](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/cover.png)

Stop VPN, Tor, proxy, datacenter, malicious and out-of-country connections on your Pelican panel, client API and SFTP. Detection runs on your own panel with free IP lists, so nothing is sent to anyone unless you turn on an external service.

🇫🇷 [Lire en français](https://github.com/olligatorugef/pelican_anti_vpn/blob/main/README.fr.md)

![Detections log](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/screen-1.png)

![Settings](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/screen-2.png)

## Features

- **7 categories**: Tor, VPN, proxy, datacenter / hosting, malicious IPs, countries and your own blocklist. For each one, choose **Ignore**, **Log** or **Block**.
- **Log-only by default**: install it, watch the detections for a few days, then block what you want. The manual blocklist is the only category set to Block out of the box.
- **Checked locally**: Tor exit nodes (torproject.org, refreshed every hour), VPN and datacenter IPv4/IPv6 ranges (X4BNet), FireHOL level 1 and country IPv4/IPv6 ranges (ipdeny.com), downloaded to the panel and refreshed every night. Lookups are a bisection search in a list stored as JSON and loaded into the process cache, so they take microseconds.
- **Country filter**: flag a list of countries, or allow only a list of countries. IPv4 and IPv6.
- **Panel, API and SFTP**: pages and Livewire actions of the client and server panels, the client API, and SFTP sign-ins (Wings sends the client's IP to the panel).
- **Sign-in page too**: choose categories (Tor for example) to block before sign-in, on the login and password reset pages, OAuth and passkeys. Off by default.
- **Tor through Cloudflare**: visitors served by Cloudflare's Onion Routing use no exit node, and are still detected as Tor.
- **Allow and block lists**: always-allowed IPs and ranges (left out of the detections and alerts), a manual blocklist, exempted users, and admins never blocked (on by default). IPv4 and IPv6, with or without a /mask.
- **Optional external services**: proxycheck.io (VPN, proxy, Tor, country, provider), [VPNDetection](https://vpndetection.io/) (VPN, Tor, country) and AbuseIPDB (reported IPs, abuse score). Keys are encrypted with your APP_KEY.
- **Discord alerts**: a message for every blocked connection, or for every detection, with the IP, user, categories and country.
- **Detections log**: every flagged connection with its date, IP, country, user, categories, place (sign-in, panel, API, SFTP) and sources. Filters, one-click "always allow" or "add to the blocklist", and statistics for the last 24 hours and 7 days.
- **Blocked page**: blocked users see a clear message with a "try again" button, in their own language.
- **English and French**, following each user's language.

## Permissions and Pelican MCP

Anti-VPN adds its own group in **Admin → Roles**, so you can give it to admins who are not root:

| Permission | Allows |
| --- | --- |
| `view antiVpn` | See the detections log and statistics |
| `manage antiVpn` | Allow or block an IP, re-check it, delete detections |
| `settings antiVpn` | Change the settings, API keys and Discord webhook included |

Root admins always have them.

With the [Pelican MCP](https://github.com/olligatorugef/pelican_mcp) plugin installed, AI assistants also get `avpn_check_ip`, `avpn_detections`, `avpn_stats` (scope `admin:read`, needs `view antiVpn`) and `avpn_list_ip` to allow or block an IP (scope `admin:write`, needs `manage antiVpn`).

## Installation

1. Download `anti-vpn.zip` from the [latest release](https://github.com/olligatorugef/pelican_anti_vpn/releases/latest) and import it in **Admin → Plugins**, or extract it to `/var/www/pelican/plugins/anti-vpn`.
2. Click **Install**. The two tables (`anti_vpn_settings`, `anti_vpn_detections`) are created.
3. Download the lists once, then let the scheduler refresh them:

   ```bash
   cd /var/www/pelican
   sudo -u www-data php artisan anti-vpn:refresh-lists
   ```

4. Open **Admin → Anti-VPN → Settings**.

The lists are refreshed by the panel's scheduler (Tor every hour at :07, the others every night at 04:23), and detections older than the retention period are removed every night at 04:40. If a feed download or validation fails, its previous valid JSON snapshot remains active; the refresh command reports a failure instead of replacing it with an incomplete list. Countries are kept one by one: a country that fails keeps its last good list while the others are updated, and a country that never had one pauses "Allow only" instead of locking its users out (the settings page says which). After upgrading from a version that used PHP cache files, run the refresh command once before enabling blocking. The panel's cron job (`php artisan schedule:run` every minute) must be running, as it is on every Pelican install.

## Behind a reverse proxy (Cloudflare, Nginx, Traefik…)

The plugin checks the IP the panel sees. If the panel is behind a proxy, add the proxy to `TRUSTED_PROXIES` in `.env`, otherwise every visitor has the proxy's IP and nothing is detected. The settings page warns you when it sees a private IP.

```env
# Cloudflare example (see https://www.cloudflare.com/ips/)
TRUSTED_PROXIES="173.245.48.0/20,103.21.244.0/22,…"
```

## Commands

| Command | What it does |
|---|---|
| `php artisan anti-vpn:refresh-lists` | Downloads and compiles every list |
| `php artisan anti-vpn:refresh-lists --only=tor` | Only one list: `tor`, `vpn`, `datacenter`, `malicious` or `countries` |
| `php artisan anti-vpn:check 203.0.113.10 --fresh` | Shows the categories, country, sources and decision for an IP |

## Locked out?

Add this line to `.env`: nothing is blocked anymore, detections are still logged.

```env
ANTI_VPN_DISABLE_BLOCKING=true
```

Admins are never blocked unless you turn that option off, or choose categories to block on the sign-in page, where nobody is recognised yet. If that happens, allow your IP or use the line above. Also, if a lookup fails the connection is allowed.

## Privacy

- The free lists are checked on your panel: no visitor IP leaves it.
- proxycheck.io, VPNDetection and AbuseIPDB, when you turn them on, receive the IP to check, once per IP and per cache period (6 hours by default).
- VPNDetection keeps a record of each lookup (the IP, the time and the key's account) for 13 months, as its [privacy policy](https://vpndetection.io/privacy) says.
- Discord alerts contain the IP, username, categories and country.
- The detections log is kept 90 days by default (configurable).

## Limits

Only connections to the panel, the API and SFTP are filtered. VPN and datacenter feeds include IPv4 and IPv6; country feeds are loaded for both address families. Players who join a game server connect to the game server directly and never reach the panel.

## Requirements

- Pelican Panel 1.0.0 or newer
- PHP `intl` extension for country names (optional, codes are shown without it)
- Outbound HTTPS to torproject.org, raw.githubusercontent.com and ipdeny.com

## Support

Open an issue on [GitHub](https://github.com/olligatorugef/pelican_anti_vpn/issues).

---

Made by **X_olli** · MIT License
