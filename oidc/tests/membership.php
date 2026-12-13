<?php

// Runs with the Panel production image and an isolated in-memory SQLite database.
require '/app/vendor/autoload.php';
$app = require '/app/bootstrap/app.php';
$app->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap();
set_exception_handler(static function (Throwable $e) { fwrite(STDERR, $e->getMessage().PHP_EOL); exit(1); });
$manifest = $app->make(Pterodactyl\Services\Extensions\ExtensionManifestValidator::class)->fromDirectory(dirname(__DIR__));
$loader = require '/app/vendor/autoload.php';
$loader->addPsr4('Oidc\\', dirname(__DIR__).'/src');

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Schema;
use Oidc\Connection;
use Oidc\Identity;
use Oidc\OidcProvider;
use Oidc\Poll;
use Pterodactyl\Services\Extensions\ExtensionManifestValidator;
use Pterodactyl\Services\Extensions\ExtensionSettingsRegistry;

function check(bool $ok, string $message): void
{
    if (!$ok) {
        throw new RuntimeException($message);
    }
}
check(DB::connection()->getDatabaseName() === ':memory:', 'Requires SQLite in memory');
Schema::create('users', fn (Blueprint $t) => $t->increments('id'));
Schema::create('servers', fn (Blueprint $t) => $t->increments('id'));
Schema::create('extension_settings', function (Blueprint $t) {
    $t->id();
    foreach (['extension','scope','key'] as $name) { $t->string($name); }
    foreach (array_keys(Pterodactyl\Services\Extensions\ExtensionSettings::SCOPES) as $scope) { $t->integer($scope.'_id')->nullable(); }
    $t->text('value');
    $t->boolean('is_secret')->default(false);
    $t->timestamps();
    $t->unique(['extension','scope','key']);
});
(require glob(dirname(__DIR__).'/database/migrations/*.php')[0])->up();
(new OidcProvider($app, $manifest))->register();
$settings = app(ExtensionSettingsRegistry::class)->get('oidc');
$issuer = 'https://localhost';
$settings->update(['enabled'=>true,'client_id'=>'test','issuer'=>$issuer,'client_secret'=>'test-secret']);
putenv('OIDC_PRIVATE_ISSUER_HOSTS=localhost');
DB::table('users')->insert(['id'=>1]);
$provider = app(Connection::class);
$id = Identity::create(['user_id'=>1,'issuer'=>$issuer,'subject'=>'123','identity_key'=>hash('sha256','test'),
    'configuration'=>$provider->version(),'credentials'=>['access'=>'initial','refresh'=>'first','expires'=>0],
    'groups'=>['admins'],'verified_at'=>time()-310]);
$mode = 'rotate';
$refreshes = 0;
Http::preventStrayRequests();
Http::fake(function (Request $r) use ($issuer, &$mode, &$refreshes) {
    if (str_ends_with($r->url(), '/.well-known/openid-configuration')) {
        return Http::response(['issuer'=>$issuer,'authorization_endpoint'=>$issuer.'/auth','token_endpoint'=>$issuer.'/token',
            'jwks_uri'=>$issuer.'/keys','userinfo_endpoint'=>$issuer.'/userinfo']);
    }
    if ($r->url() === $issuer.'/token') {
        ++$refreshes;
        if ($mode === 'revoked') {
            return Http::response(['error'=>'invalid_grant'],400);
        }
        check($r['refresh_token']==='first','Unexpected refresh token');
        return Http::response(['token_type'=>'Bearer','access_token'=>'second-access','refresh_token'=>'second-refresh','expires_in'=>3600]);
    }
    check($r->url()===$issuer.'/userinfo', 'Unexpected destination');
    check($r->hasHeader('Authorization','Bearer second-access'), 'Wrong access token');
    return match ($mode) {
        'rotate' => Http::response([],503),
        'removed' => Http::response(['sub'=>'123','groups'=>[]]),
        'missing' => Http::response(['sub'=>'123']),
        'changed' => Http::response(['sub'=>'other','groups'=>['admins']]),
    };
});
$poll = app(Poll::class);
$verified = $id->verified_at;
$poll->pollOne($id->id,$provider);
$id->refresh();
check($id->credentials['refresh']==='second-refresh' && $id->verified_at===$verified,'Lost rotated token or extended stale grants');
check(!str_contains($id->getRawOriginal('credentials'),'second-refresh'),'Credentials stored in plaintext');
$mode = 'removed';
$poll->pollOne($id->id,$provider);
$id->refresh();
check($id->groups===[] && $id->verified_at > $verified && $refreshes===1,'Empty group list failed to revoke');
foreach (['missing','changed','revoked'] as $mode) {
    $id->update(['groups'=>['admins'],'verified_at'=>time()-310,
        'credentials'=>['access'=>'second-access','refresh'=>'first','expires'=>$mode==='revoked' ? 0 : time()+300]]);
    $poll->pollOne($id->id,$provider);
    $id->refresh();
    check($id->groups===[] && $id->verified_at===0 && !$id->credentials,'Invalid response retained access: '.$mode);
}
echo "Membership refresh and failure handling passed\n";
