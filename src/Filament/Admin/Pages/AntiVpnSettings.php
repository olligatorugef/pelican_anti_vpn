<?php

namespace Xolli\AntiVpn\Filament\Admin\Pages;

use App\Models\User;
use BackedEnum;
use Closure;
use Filament\Actions\Action;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TagsInput;
use Filament\Forms\Components\Textarea;
use Filament\Forms\Components\TextInput;
use Filament\Forms\Components\Toggle;
use Filament\Forms\Components\ToggleButtons;
use Filament\Forms\Concerns\InteractsWithForms;
use Filament\Notifications\Notification;
use Filament\Pages\Page;
use Filament\Schemas\Components\Callout;
use Filament\Schemas\Components\Section;
use Filament\Schemas\Components\Tabs;
use Filament\Schemas\Components\Tabs\Tab;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Contracts\HasSchemas;
use Filament\Schemas\Schema;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Throwable;
use UnitEnum;
use Xolli\AntiVpn\Services\Detector;
use Xolli\AntiVpn\Services\IpLists;
use Xolli\AntiVpn\Services\Notifier;
use Xolli\AntiVpn\Support\Countries;
use Xolli\AntiVpn\Support\Permissions;
use Xolli\AntiVpn\Support\ClientIp;
use Xolli\AntiVpn\Support\Settings;

/**
 * @property Schema $form
 */
class AntiVpnSettings extends Page implements HasSchemas
{
    use InteractsWithForms;

    protected static string|BackedEnum|null $navigationIcon = 'tabler-shield-lock';

    protected static ?int $navigationSort = 1;

    protected static ?string $slug = 'anti-vpn';

    protected string $view = 'anti-vpn::admin-settings';

    /** @var array<string, mixed>|null */
    public ?array $data = [];

    private static function t(string $key, array $replace = []): string
    {
        return trans('anti-vpn::messages.' . $key, $replace);
    }

    public static function canAccess(): bool
    {
        return Permissions::can(user(), Permissions::SETTINGS);
    }

    public static function getNavigationGroup(): string|UnitEnum|null
    {
        return 'Anti-VPN';
    }

    public static function getNavigationLabel(): string
    {
        return self::t('settings.navigation');
    }

    public function getTitle(): string
    {
        return self::t('settings.title');
    }

    public function mount(): void
    {
        $values = Settings::all();
        foreach (Settings::SECRET as $secret) {
            $values[$secret] = '';
        }
        $this->form->fill($values);
    }

    private static function actionField(string $category, ?string $help = null): ToggleButtons
    {
        return ToggleButtons::make('action_' . $category)
            ->label(Settings::label($category))
            ->helperText($help)
            ->inline()
            ->options(['off' => self::t('actions.off'), 'log' => self::t('actions.log'), 'block' => self::t('actions.block')])
            ->colors(['off' => 'gray', 'log' => 'warning', 'block' => 'danger'])
            ->icons(['off' => 'tabler-eye-off', 'log' => 'tabler-notes', 'block' => 'tabler-ban'])
            ->required();
    }

    private static function ipRule(): Closure
    {
        return fn () => function (string $attribute, $value, Closure $fail) {
            [$ip, $bits] = array_pad(explode('/', (string) $value, 2), 2, null);
            $max = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 128 : 32;
            if (!filter_var($ip, FILTER_VALIDATE_IP) || ($bits !== null && (!ctype_digit($bits) || (int) $bits > $max))) {
                $fail(self::t('settings.invalid_ip', ['value' => $value]));
            }
        };
    }

    public function form(Schema $schema): Schema
    {
        $lists = app(IpLists::class)->status();
        $listHelp = function (string $name) use ($lists) {
            if (!isset($lists[$name]['count'])) {
                return self::t('settings.list_missing');
            }

            return self::t('settings.list_status', [
                'count' => number_format((int) $lists[$name]['count'], 0, ',', ' '),
                'date' => Carbon::parse($lists[$name]['updated_at'])->diffForHumans(),
            ]);
        };
        $ip = ClientIp::of(request());
        $behindProxy = !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);

        return $schema
            ->statePath('data')
            ->components([
                Callout::make(self::t('settings.blocking_disabled'))
                    ->warning()
                    ->columnSpanFull()
                    ->visible(fn () => Settings::blockingDisabled()),
                Callout::make(self::t('settings.proxy_warning', ['ip' => $ip]))
                    ->danger()
                    ->columnSpanFull()
                    ->visible($behindProxy),
                Tabs::make('tabs')->persistTabInQueryString()->columnSpanFull()->tabs([
                    Tab::make('detection')
                        ->label(self::t('settings.tabs.detection'))
                        ->icon('tabler-radar')
                        ->schema([
                            Toggle::make('enabled')->label(self::t('settings.enabled'))->inline(false),
                            Section::make(self::t('settings.actions_title'))
                                ->description(self::t('settings.actions_description'))
                                ->schema([
                                    self::actionField('tor', self::t('settings.help.tor')),
                                    self::actionField('vpn', self::t('settings.help.vpn')),
                                    self::actionField('proxy', self::t('settings.help.proxy')),
                                    self::actionField('datacenter', self::t('settings.help.datacenter')),
                                    self::actionField('malicious', self::t('settings.help.malicious')),
                                ]),
                            Section::make(self::t('settings.where_title'))->columns(3)->schema([
                                Toggle::make('check_panel')->label(self::t('settings.check_panel'))->inline(false),
                                Toggle::make('check_api')->label(self::t('settings.check_api'))->inline(false),
                                Toggle::make('check_sftp')->label(self::t('settings.check_sftp'))->inline(false),
                            ]),
                            Select::make('block_before_login')
                                ->label(self::t('settings.block_before_login'))
                                ->helperText(self::t('settings.block_before_login_help'))
                                ->multiple()
                                ->options(fn () => collect(Settings::CATEGORIES)->mapWithKeys(fn ($c) => [$c => Settings::label($c)])->all()),
                            Textarea::make('block_message')
                                ->label(self::t('settings.block_message'))
                                ->helperText(self::t('settings.block_message_help'))
                                ->placeholder(self::t('blocked.default_message'))
                                ->rows(3),
                        ]),
                    Tab::make('countries')
                        ->label(self::t('settings.tabs.countries'))
                        ->icon('tabler-world-pin')
                        ->schema([
                            Callout::make(self::t('settings.countries_info'))->info(),
                            ToggleButtons::make('country_mode')
                                ->label(self::t('settings.country_mode'))
                                ->inline()
                                ->live()
                                ->options(['deny' => self::t('settings.country_deny'), 'allow' => self::t('settings.country_allow')])
                                ->icons(['deny' => 'tabler-world-off', 'allow' => 'tabler-world-check'])
                                ->colors(['deny' => 'danger', 'allow' => 'success'])
                                ->required(),
                            Select::make('countries')
                                ->label(fn (Get $get) => self::t($get('country_mode') === 'allow' ? 'settings.countries_allowed' : 'settings.countries_denied'))
                                ->helperText(fn () => isset($lists['countries']['count'])
                                    ? $listHelp('countries') . ($lists['countries']['missing'] ? ' · ' . self::t('settings.countries_missing', ['codes' => implode(', ', $lists['countries']['missing'])]) : '')
                                        . ($lists['countries']['missing'] && Settings::get('country_mode') === 'allow' ? ' ' . self::t('settings.countries_paused') : '')
                                        . ($lists['countries']['stale'] ? ' · ' . self::t('settings.countries_stale', ['codes' => implode(', ', $lists['countries']['stale'])]) : '')
                                    : self::t('settings.countries_none'))
                                ->multiple()
                                ->searchable()
                                ->options(fn () => Countries::options()),
                            self::actionField('country', self::t('settings.help.country')),
                        ]),
                    Tab::make('access')
                        ->label(self::t('settings.tabs.access'))
                        ->icon('tabler-shield-check')
                        ->schema([
                            Section::make(self::t('settings.exemptions_title'))->schema([
                                Toggle::make('exempt_admins')->label(self::t('settings.exempt_admins'))->helperText(self::t('settings.exempt_admins_help'))->inline(false),
                                Select::make('exempt_user_ids')->label(self::t('settings.exempt_users'))->multiple()->searchable()
                                    ->options(fn () => User::query()->orderBy('username')->get(['id', 'username', 'email'])->mapWithKeys(fn ($u) => [$u->id => "$u->username ($u->email)"])->all()),
                                TagsInput::make('ip_whitelist')->label(self::t('settings.whitelist'))->placeholder('203.0.113.10, 198.51.100.0/24')
                                    ->helperText(self::t('settings.whitelist_help'))
                                    ->nestedRecursiveRules([self::ipRule()]),
                            ]),
                            Section::make(self::t('settings.blocklist_title'))->schema([
                                TagsInput::make('ip_blocklist')->label(self::t('settings.blocklist'))->placeholder('203.0.113.10, 2001:db8::/32')
                                    ->helperText(self::t('settings.blocklist_help'))
                                    ->nestedRecursiveRules([self::ipRule()]),
                                self::actionField('custom'),
                            ]),
                        ]),
                    Tab::make('lists')
                        ->label(self::t('settings.tabs.lists'))
                        ->icon('tabler-list')
                        ->columns(2)
                        ->schema([
                            Callout::make(self::t('settings.lists_info'))->info()->columnSpanFull(),
                            Toggle::make('list_tor')->label('Tor (torproject.org)')->helperText($listHelp('tor'))->inline(false),
                            Toggle::make('list_vpn')->label('VPN (X4BNet)')->helperText($listHelp('vpn'))->inline(false),
                            Toggle::make('list_datacenter')->label('Datacenter (X4BNet)')->helperText($listHelp('datacenter'))->inline(false),
                            Toggle::make('list_malicious')->label('FireHOL level 1')->helperText($listHelp('malicious'))->inline(false),
                            TextInput::make('cache_hours')->label(self::t('settings.cache_hours'))->numeric()->integer()->minValue(1)->maxValue(72)->suffix(self::t('settings.hours'))->required(),
                            TextInput::make('retention_days')->label(self::t('settings.retention_days'))->numeric()->integer()->minValue(1)->maxValue(3650)->suffix(self::t('settings.days'))->required(),
                        ]),
                    Tab::make('external')
                        ->label(self::t('settings.tabs.external'))
                        ->icon('tabler-world')
                        ->columns(2)
                        ->schema([
                            Callout::make(self::t('settings.external_info'))->warning()->columnSpanFull(),
                            Toggle::make('proxycheck_enabled')->label(self::t('settings.proxycheck'))->helperText(self::t('settings.proxycheck_help'))->inline(false),
                            self::secretField('proxycheck_key', self::t('settings.proxycheck_key'), self::t('settings.optional')),
                            Toggle::make('vpndetection_enabled')->label(self::t('settings.vpndetection'))->helperText(self::t('settings.vpndetection_help'))->inline(false),
                            self::secretField('vpndetection_key', self::t('settings.vpndetection_key'), self::t('settings.required_for_vpndetection')),
                            Toggle::make('abuseipdb_enabled')->label(self::t('settings.abuseipdb'))->helperText(self::t('settings.abuseipdb_help'))->inline(false),
                            self::secretField('abuseipdb_key', self::t('settings.abuseipdb_key'), self::t('settings.required_for_abuseipdb')),
                            TextInput::make('abuseipdb_threshold')->label(self::t('settings.abuseipdb_threshold'))->numeric()->integer()->minValue(1)->maxValue(100)->suffix('/ 100')->required(),
                        ]),
                    Tab::make('notifications')
                        ->label(self::t('settings.tabs.notifications'))
                        ->icon('tabler-brand-discord')
                        ->columns(2)
                        ->schema([
                            Toggle::make('discord_enabled')->label(self::t('settings.discord_enabled'))->inline(false)->columnSpanFull(),
                            self::secretField('discord_webhook', self::t('settings.discord_webhook'), 'https://discord.com/api/webhooks/…')
                                ->rule(fn () => function (string $attribute, $value, Closure $fail) {
                                    if ($value !== null && $value !== '' && !Notifier::validWebhook($value)) {
                                        $fail(self::t('settings.discord_invalid'));
                                    }
                                }),
                            ToggleButtons::make('discord_events')
                                ->label(self::t('settings.discord_events'))
                                ->inline()
                                ->options(['blocked' => self::t('settings.discord_blocked'), 'all' => self::t('settings.discord_all')])
                                ->required(),
                        ]),
                ]),
            ]);
    }

    private static function secretField(string $name, string $label, string $placeholder): TextInput
    {
        return TextInput::make($name)
            ->label($label)
            ->password()
            ->revealable()
            ->autocomplete('new-password')
            ->extraInputAttributes(['data-lpignore' => 'true', 'data-1p-ignore' => 'true', 'data-bwignore' => 'true'])
            ->placeholder(fn () => Settings::get($name) ? '•••••• (' . self::t('settings.saved') . ')' : $placeholder);
    }

    public function save(): void
    {
        abort_unless(static::canAccess(), 403);
        $data = $this->form->getState();
        foreach (['cache_hours', 'abuseipdb_threshold', 'retention_days'] as $k) {
            $data[$k] = (int) $data[$k];
        }
        $data['exempt_user_ids'] = array_values(array_map('intval', $data['exempt_user_ids'] ?? []));
        foreach (['ip_whitelist', 'ip_blocklist'] as $k) {
            $data[$k] = array_values(array_unique(array_map('trim', $data[$k] ?? [])));
        }
        $data['countries'] = array_values(array_unique(array_map('strtoupper', $data['countries'] ?? [])));
        $data['block_before_login'] = array_values($data['block_before_login'] ?? []);
        $data['block_message'] = trim((string) ($data['block_message'] ?? ''));

        $countriesChanged = $data['countries'] !== Settings::strings('countries');
        Settings::save($data);
        foreach (Settings::SECRET as $secret) {
            $this->data[$secret] = '';
        }
        Log::info('[anti-vpn] settings changed by ' . user()?->username);

        if ($countriesChanged) {
            try {
                $result = app(IpLists::class)->refresh(['countries']);
                if ($data['countries'] !== []) {
                    Notification::make()->title(self::t('settings.countries_downloaded', ['count' => number_format($result['countries'] ?? 0, 0, ',', ' ')]))->success()->send();
                }
            } catch (Throwable $e) {
                Notification::make()->title(self::t('settings.refresh_failed'))->body($e->getMessage())->danger()->send();
            }
        }

        Detector::bumpVersion(); // list and service settings change the result for every IP
        Notification::make()->title(self::t('settings.saved_notification'))->success()->send();
    }

    protected function getHeaderActions(): array
    {
        return [
            Action::make('test_ip')
                ->label(self::t('settings.test_ip'))
                ->icon('tabler-search')
                ->color('gray')
                ->schema([TextInput::make('ip')->label(self::t('detections.ip'))->required()->ip()->default(fn () => ClientIp::of(request()))])
                ->action(function (array $data) {
                    $detector = app(Detector::class);
                    $analysis = $detector->analyze($data['ip'], true);
                    $decision = $detector->evaluate(null, $data['ip']);
                    $labels = array_map(Settings::label(...), $analysis['categories']);
                    $country = $analysis['country'] ? Countries::flag($analysis['country']) . ' ' . Countries::name($analysis['country']) : null;
                    Notification::make()
                        ->title($data['ip'] . ' : ' . ($labels ? implode(', ', $labels) : self::t('settings.test_clean')))
                        ->body(implode(' · ', array_filter([
                            self::t('settings.test_decision', ['decision' => self::t('decisions.' . $decision['action'])]),
                            $country,
                            json_encode($analysis['sources'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                        ])))
                        ->color($decision['action'] === 'block' ? 'danger' : ($decision['action'] === 'log' ? 'warning' : 'success'))
                        ->persistent()
                        ->send();
                }),
            Action::make('test_discord')
                ->label(self::t('settings.discord_test'))
                ->icon('tabler-brand-discord')
                ->color('gray')
                ->visible(fn () => (bool) Settings::get('discord_webhook'))
                ->action(function () {
                    $error = app(Notifier::class)->test((string) Settings::get('discord_webhook'));
                    $error === null
                        ? Notification::make()->title(self::t('settings.discord_sent'))->success()->send()
                        : Notification::make()->title(self::t('settings.discord_failed'))->body($error)->danger()->send();
                }),
            Action::make('refresh_lists')
                ->label(self::t('settings.refresh_lists'))
                ->icon('tabler-download')
                ->color('gray')
                ->action(function () {
                    $done = [];
                    $errors = [];
                    foreach (IpLists::names() as $name) {
                        try {
                            $done += app(IpLists::class)->refresh([$name]);
                        } catch (Throwable $e) {
                            $errors[] = $e->getMessage();
                        }
                    }
                    Detector::bumpVersion();
                    Notification::make()
                        ->title(self::t($errors ? 'settings.refresh_partial' : 'settings.refresh_done'))
                        ->body(collect($done)->filter()->map(fn ($n, $k) => "$k: " . number_format($n, 0, ',', ' '))->implode(' · ') . ($errors ? "\n" . implode("\n", $errors) : ''))
                        ->color($errors ? 'warning' : 'success')
                        ->send();
                }),
            Action::make('save')
                ->label(self::t('settings.save'))
                ->icon('tabler-device-floppy')
                ->action('save')
                ->keyBindings(['mod+s']),
        ];
    }
}
