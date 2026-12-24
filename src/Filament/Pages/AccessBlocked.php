<?php

namespace Xolli\AntiVpn\Filament\Pages;

use Filament\Actions\Action;
use Filament\Facades\Filament;
use Filament\Notifications\Notification;
use Filament\Pages\SimplePage;
use Filament\Schemas\Components\Actions;
use Filament\Schemas\Components\Text;
use Filament\Schemas\Schema;
use Filament\Support\Enums\Size;
use Illuminate\Contracts\Support\Htmlable;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/** Shown when the connection is blocked. Route: /access-blocked (app panel). */
class AccessBlocked extends SimplePage
{
    public array $categories = [];

    public function mount(): void
    {
        $decision = app(Detector::class)->evaluate(Filament::auth()->user(), ClientIp::of(request()));
        if ($decision['action'] !== 'block') {
            redirect()->intended(Filament::getPanel('app')->getUrl());

            return;
        }
        $this->categories = array_map(Settings::label(...), $decision['categories']);
    }

    protected function getLayoutData(): array
    {
        return [...parent::getLayoutData(), 'hasDatabaseNotifications' => false];
    }

    public function getTitle(): string|Htmlable
    {
        return trans('anti-vpn::messages.blocked.title');
    }

    public function getHeading(): string|Htmlable|null
    {
        return trans('anti-vpn::messages.blocked.heading');
    }

    public function getSubheading(): string|Htmlable|null
    {
        return Settings::blockMessage();
    }

    public function content(Schema $schema): Schema
    {
        return $schema->components([
            Text::make(trans('anti-vpn::messages.blocked.detected', [
                'categories' => implode(', ', $this->categories) ?: '—',
                'ip' => ClientIp::of(request()),
            ]))
                ->color('danger')
                ->size('xs'),
            Actions::make([
                Action::make('retry')
                    ->label(trans('anti-vpn::messages.blocked.retry'))
                    ->button()
                    ->icon('tabler-refresh')
                    ->size(Size::Large)
                    ->action(function () {
                        $ip = ClientIp::of(request());
                        $decision = app(Detector::class)->evaluate(Filament::auth()->user(), $ip);
                        if ($decision['action'] === 'block') {
                            Notification::make()
                                ->title(trans('anti-vpn::messages.blocked.still_blocked'))
                                ->body(trans('anti-vpn::messages.blocked.still_blocked_body', ['ip' => $ip]))
                                ->danger()
                                ->send();

                            return;
                        }
                        $this->redirect(Filament::getPanel('app')->getUrl());
                    }),
            ])->fullWidth(),
            Actions::make([
                Action::make('logout')
                    ->label(trans('anti-vpn::messages.blocked.logout'))
                    ->icon('tabler-logout')
                    ->color('gray')
                    ->link()
                    ->action(function () {
                        Filament::auth()->logout();
                        session()->invalidate();
                        session()->regenerateToken();
                        $this->redirect(Filament::getPanel('app')->getLoginUrl() ?? url('/login'));
                    }),
            ])->alignCenter(),
        ]);
    }
}
