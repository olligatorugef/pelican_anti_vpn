<?php

namespace Xolli\AntiVpn\Filament\Admin\Resources\Detections;

use App\Filament\Components\Tables\Columns\DateTimeColumn;
use BackedEnum;
use Filament\Actions\Action;
use Filament\Actions\ActionGroup;
use Filament\Actions\BulkActionGroup;
use Filament\Actions\DeleteBulkAction;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use UnitEnum;
use Xolli\AntiVpn\Filament\Admin\Resources\Detections\Pages\ListDetections;
use Xolli\AntiVpn\Filament\Admin\Resources\Detections\Widgets\DetectionStats;
use Xolli\AntiVpn\Models\Detection;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Support\Countries;
use Xolli\AntiVpn\Support\Permissions;
use Xolli\AntiVpn\Support\Settings;

class DetectionResource extends Resource
{
    protected static ?string $model = Detection::class;

    protected static string|BackedEnum|null $navigationIcon = 'tabler-radar';

    protected static ?int $navigationSort = 2;

    protected static ?string $slug = 'anti-vpn-detections';

    private static function t(string $key, array $replace = []): string
    {
        return trans('anti-vpn::messages.' . $key, $replace);
    }

    public static function canAccess(): bool
    {
        return Permissions::can(user(), Permissions::VIEW);
    }

    public static function canCreate(): bool
    {
        return false;
    }

    public static function getNavigationGroup(): string|UnitEnum|null
    {
        return 'Anti-VPN';
    }

    public static function getNavigationLabel(): string
    {
        return self::t('detections.navigation');
    }

    public static function getModelLabel(): string
    {
        return self::t('detections.singular');
    }

    public static function getPluralModelLabel(): string
    {
        return self::t('detections.navigation');
    }

    public static function getNavigationBadge(): ?string
    {
        $n = Detection::withoutAllowed()->where('created_at', '>=', now()->subDay())->count();

        return $n ? (string) $n : null;
    }

    public static function getNavigationBadgeTooltip(): ?string
    {
        return self::t('detections.badge_tooltip');
    }

    public static function getWidgets(): array
    {
        return [DetectionStats::class];
    }

    private static function canManage(): bool
    {
        return Permissions::can(user(), Permissions::MANAGE);
    }

    private static function addToList(string $key, string $ip): void
    {
        abort_unless(self::canManage(), 403);
        Settings::save([$key => array_values(array_unique([...Settings::strings($key), $ip]))]);
        Detector::bumpVersion();
    }

    public static function table(Table $table): Table
    {
        return $table
            ->modifyQueryUsing(fn (Builder $query) => $query->withoutAllowed())
            ->defaultSort('created_at', 'desc')
            ->poll('30s')
            ->columns([
                DateTimeColumn::make('created_at')->label(self::t('detections.date'))->sortable(),
                TextColumn::make('action')->label(self::t('detections.action'))->badge()
                    ->formatStateUsing(fn (string $state) => self::t('detections.' . $state))
                    ->color(fn (string $state) => $state === 'blocked' ? 'danger' : 'warning'),
                TextColumn::make('ip')->label(self::t('detections.ip'))->searchable()->copyable()->fontFamily('mono'),
                TextColumn::make('country')->label(self::t('detections.country'))
                    ->formatStateUsing(fn (?string $state) => $state ? Countries::name($state) : null)
                    ->tooltip(fn (Detection $record) => $record->country)
                    ->placeholder('—'),
                TextColumn::make('username')->label(self::t('detections.user'))->searchable()->placeholder('—'),
                TextColumn::make('categories')->label(self::t('detections.detected'))->badge()
                    ->color(fn (string $state) => in_array($state, ['malicious', 'custom', 'tor'], true) ? 'danger' : 'gray')
                    ->formatStateUsing(fn (string $state) => Settings::label($state)),
                TextColumn::make('context')->label(self::t('detections.where'))->badge()->color('info')
                    ->formatStateUsing(fn (string $state) => self::t('contexts.' . $state)),
                TextColumn::make('path')->label(self::t('detections.path'))->toggleable(isToggledHiddenByDefault: true)->limit(40),
                TextColumn::make('sources')->label(self::t('detections.sources'))->toggleable(isToggledHiddenByDefault: true)
                    ->formatStateUsing(fn ($state) => is_array($state) ? json_encode($state, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) : (string) $state)
                    ->wrap(),
            ])
            ->filters([
                SelectFilter::make('action')->label(self::t('detections.action'))
                    ->options(['blocked' => self::t('detections.blocked'), 'logged' => self::t('detections.logged')]),
                SelectFilter::make('context')->label(self::t('detections.where'))
                    ->options(collect(['login', 'panel', 'api', 'sftp'])->mapWithKeys(fn ($c) => [$c => self::t('contexts.' . $c)])->all()),
                SelectFilter::make('category')->label(self::t('detections.detected'))
                    ->options(collect(Settings::CATEGORIES)->mapWithKeys(fn ($c) => [$c => Settings::label($c)])->all())
                    ->query(fn (Builder $query, array $data) => $data['value'] ? $query->whereJsonContains('categories', $data['value']) : $query),
            ])
            ->recordActions([
                ActionGroup::make([
                    Action::make('whitelist')
                        ->label(self::t('detections.allow_ip'))
                        ->icon('tabler-check')
                        ->color('success')
                        ->requiresConfirmation()
                        ->modalDescription(fn (Detection $d) => self::t('detections.allow_ip_confirm', ['ip' => $d->ip]))
                        ->hidden(fn (Detection $d) => !self::canManage() || in_array($d->ip, Settings::strings('ip_whitelist'), true))
                        ->action(function (Detection $d) {
                            self::addToList('ip_whitelist', $d->ip);
                            Notification::make()->title(self::t('detections.allowed', ['ip' => $d->ip]))->success()->send();
                        }),
                    Action::make('blocklist')
                        ->label(self::t('detections.block_ip'))
                        ->icon('tabler-ban')
                        ->color('danger')
                        ->requiresConfirmation()
                        ->modalDescription(fn (Detection $d) => self::t('detections.block_ip_confirm', ['ip' => $d->ip]))
                        ->hidden(fn (Detection $d) => !self::canManage() || in_array($d->ip, Settings::strings('ip_blocklist'), true))
                        ->action(function (Detection $d) {
                            self::addToList('ip_blocklist', $d->ip);
                            Notification::make()->title(self::t('detections.blocked_ip', ['ip' => $d->ip]))->success()->send();
                        }),
                    Action::make('recheck')
                        ->label(self::t('detections.recheck'))
                        ->icon('tabler-refresh')
                        ->color('gray')
                        ->visible(fn () => self::canManage())
                        ->action(function (Detection $d) {
                            $analysis = app(Detector::class)->analyze($d->ip, true);
                            $labels = array_map(Settings::label(...), $analysis['categories']);
                            Notification::make()
                                ->title($d->ip . ' : ' . ($labels ? implode(', ', $labels) : self::t('settings.test_clean')))
                                ->color($labels ? 'warning' : 'success')
                                ->send();
                        }),
                ]),
            ])
            ->toolbarActions([
                BulkActionGroup::make([DeleteBulkAction::make()->visible(fn () => self::canManage())]),
            ]);
    }

    public static function getPages(): array
    {
        return ['index' => ListDetections::route('/')];
    }
}
