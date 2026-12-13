<?php

namespace Oidc;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\Facades\Event;
use Pterodactyl\Events\Auth\DirectLogin;
use Pterodactyl\Extensions\ExtensionProvider;
use Pterodactyl\Services\Extensions\ExtensionSettingDefinition as Setting;
use Pterodactyl\Services\Extensions\ExtensionSettingsDefinition;

final class OidcProvider extends ExtensionProvider
{
    public function register(): void
    {
        $this->app->scoped(Access::class);
        $this->registerSettings(new ExtensionSettingsDefinition($this->settings(), [
            Setting::make('enabled','enabled',false,['boolean'])->field('toggle')->label('Enable sign-in and group mappings')->frontend()->public(),
            Setting::make('issuer','issuer','',['nullable','url:https','max:2048'])->label('Issuer URL'),
            Setting::make('client_id','client_id','',['nullable','string','max:255'])->label('Client ID'),
            Setting::make('client_secret','client_secret','',['nullable','string','max:4096'])->label('Client secret')->secret(),
            Setting::make('scopes','scopes','openid profile email offline_access',['required','string','max:512'])->label('Scopes'),
            Setting::make('groups_claim','groups_claim','groups',['required','string','max:255'])->label('UserInfo group claim'),
            Setting::make('label','label','Sign in with OpenID Connect',['required','string','max:100'])->label('Login button')->frontend()->public(),
        ]));
    }

    public function boot(): void
    {
        $this->registerApiRoutes();
        $this->registerWebRoutes($this->extensionPath('routes','web.php'));
        $this->registerAuthenticatedWebRoutes($this->extensionPath('routes','account.php'));
        $this->registerCommands([Poll::class]);
        $this->registerSchedule(fn (Schedule $schedule) => $schedule->command('oidc:poll')->everyMinute()->withoutOverlapping(10));
        Event::listen([\Pterodactyl\Events\Extensions\ExtensionDisabling::class, \Pterodactyl\Events\Extensions\ExtensionRemoving::class], function ($event) {
            if ($event->manifest->id === 'oidc') {
                Revoke::clear();
            }
        });
        Event::listen(DirectLogin::class, fn ($event) => app(Login::class)->established($event));
        Event::listen(RouteMatched::class, function ($event) {
            if ($event->request->is('api/client/servers/*/websocket', 'api/client/servers/*/files/download',
                'api/client/servers/*/files/upload', 'api/client/servers/*/backups/*/download')) {
                $event->route->middleware(BoundNodeCredential::class);
            }
            if ($event->request->is('api/admin/extensions/oidc/settings') && !$event->request->isMethodSafe()) {
                $event->route->middleware(RecentAdmin::class);
            }
        });
        Access::boot();
    }
}
