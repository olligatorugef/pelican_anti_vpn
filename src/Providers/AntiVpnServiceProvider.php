<?php

namespace Xolli\AntiVpn\Providers;

use App\Models\User;
use Illuminate\Auth\Events\Login;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Throwable;
use Xolli\AntiVpn\Http\Middleware\BlockFlaggedGuest;
use Xolli\AntiVpn\Http\Middleware\BlockFlaggedIpApi;
use Xolli\AntiVpn\Models\Detection;
use Xolli\AntiVpn\Mcp\AntiVpnTools;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Permissions;

class AntiVpnServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Our role permissions, in Admin → Roles next to the panel's own.
        Permissions::register();

        // Names our permission group in Admin → Roles (merged into the panel's admin/role.php).
        $this->callAfterResolving('translator', function ($translator) {
            $translator->addPath(dirname(__DIR__, 2) . '/resources/panel-lang');
        });
    }

    public function boot(): void
    {
        // With the Pelican MCP plugin installed, add our tools through its documented extension point.
        $registry = 'Xolli\\PelicanMcp\\Mcp\\ToolRegistry';
        if (class_exists($registry) && property_exists($registry, 'groups') && !in_array(AntiVpnTools::class, $registry::$groups, true)) {
            $registry::$groups[] = AntiVpnTools::class;
        }

        $router = $this->app['router'];
        $router->pushMiddlewareToGroup('client-api', BlockFlaggedIpApi::class);
        $router->pushMiddlewareToGroup('daemon', BlockFlaggedIpApi::class);
        $router->pushMiddlewareToGroup('web', BlockFlaggedGuest::class . ':web');

        // Every panel sign-in is analysed, and logged when the IP is flagged.
        Event::listen(Login::class, function (Login $event) {
            try {
                if ($event->user instanceof User && !app()->runningInConsole()) {
                    app(Detector::class)->check($event->user, ClientIp::of(request()), 'login', request()->path());
                }
            } catch (Throwable $e) {
                report($e);
            }
        });

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) {
            $schedule->command('anti-vpn:refresh-lists', ['--only' => 'tor'])->hourlyAt(7)->withoutOverlapping(30)->runInBackground();
            $schedule->command('anti-vpn:refresh-lists')->dailyAt('04:23')->withoutOverlapping(60)->runInBackground();
            $schedule->command('model:prune', ['--model' => Detection::class])->dailyAt('04:40');
        });
    }
}
