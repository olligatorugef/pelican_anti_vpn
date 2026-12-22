<?php

namespace Xolli\AntiVpn\Providers;

use App\Models\User;
use Illuminate\Auth\Events\Login;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use Throwable;
use Xolli\AntiVpn\Http\Middleware\BlockFlaggedIpApi;
use Xolli\AntiVpn\Models\Detection;
use Xolli\AntiVpn\Services\Detector;

class AntiVpnServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        $router = $this->app['router'];
        $router->pushMiddlewareToGroup('client-api', BlockFlaggedIpApi::class);
        $router->pushMiddlewareToGroup('daemon', BlockFlaggedIpApi::class);

        // Every panel sign-in is analysed, and logged when the IP is flagged.
        Event::listen(Login::class, function (Login $event) {
            try {
                if ($event->user instanceof User && !app()->runningInConsole()) {
                    app(Detector::class)->check($event->user, (string) request()->ip(), 'login', request()->path());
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
