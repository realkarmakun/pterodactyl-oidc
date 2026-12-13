<?php

namespace Oidc;

use DomainException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Pterodactyl\Contracts\Users\CompletesLogins;
use Pterodactyl\Contracts\Users\CreatesUsers;
use Pterodactyl\Events\Auth\DirectLogin;
use Pterodactyl\Models\User;
use Throwable;

final class Login
{
    public function __construct(private Connection $provider, private Request $request) {}

    public function start(string $mode)
    {
        $actor = $this->request->user();
        abort_unless($mode === 'test' || $this->provider->setting('enabled'), 404);
        abort_if($mode === 'login' && $actor || $mode !== 'login' && !$actor, 403);
        if ($mode === 'test') {
            abort_unless($actor->root_admin && $this->recent($actor), 403);
        }
        if ($mode === 'link') {
            abort_unless($this->recent($actor, true), 403, 'Sign in with your Panel credentials to link an identity.');
        }
        $flow = ['mode' => $mode, 'user' => $actor?->id, 'started' => time(), 'version' => $this->provider->version(),
            'state' => Str::random(64), 'nonce' => Str::random(64), 'verifier' => Str::random(96)];
        $url = $this->provider->authorization($flow);
        $this->request->session()->put('oidc.flow', $flow);
        return response()->json(['url' => $url])->header('Cache-Control', 'no-store');
    }

    public function callback()
    {
        $session = $this->request->session();
        $flow = $session->pull('oidc.flow');
        try {
            throw_unless(is_array($flow) && $flow['started'] > time()-300 && $flow['version'] === $this->provider->version()
                && $flow['user'] === $this->request->user()?->id
                && is_string($this->request->query('state')) && hash_equals($flow['state'], $this->request->query('state'))
                && Cache::add('oidc:used:'.hash('sha256', $flow['state']), true, 600), DomainException::class);
            throw_unless($flow['mode'] === 'test' || $this->provider->setting('enabled'), DomainException::class);
            $code = $this->request->query('code');
            throw_unless(is_string($code) && $code !== '' && !$this->request->has('error'), DomainException::class);
            [$subject, $claims, $tokens] = $this->provider->exchange($code, $flow);
            if ($flow['mode'] === 'test') {
                $this->provider->groups($claims);
                throw_unless(is_string($tokens['refresh']) && $tokens['refresh'] !== '', DomainException::class, 'Provider did not issue offline credentials.');
                abort_unless($this->request->user()->root_admin && $this->recent($this->request->user()), 403);
                return redirect('/panel/oidc?connection=ok');
            }
            try {
                $groups = $this->provider->groups($claims);
            } catch (DomainException) {
                // A verified identity can still use its ordinary Panel account.
                $groups = [];
                $tokens = null;
            }
            $issuer = $this->provider->setting('issuer');
            $key = hash('sha256', serialize([$issuer, $subject]));
            $identity = Identity::where('identity_key', $key)->first();
            $candidate = ['identity_key' => $key, 'issuer' => $issuer, 'subject' => $subject, 'configuration' => $flow['version'],
                'credentials' => $tokens, 'groups' => $groups, 'verified_at' => time()];
            if ($flow['mode'] === 'link') {
                throw_if($identity && $identity->user_id != $flow['user'], DomainException::class);
                $this->hold('link', $flow['user'], $candidate);
                return redirect('/account/oidc');
            }
            if ($identity) {
                $user = User::findOrFail($identity->user_id);
            } else {
                $email = $claims['email'] ?? null;
                throw_unless(($claims['email_verified'] ?? false) === true && is_string($email)
                    && filter_var($email, FILTER_VALIDATE_EMAIL), DomainException::class);
                $user = User::where('email', $email)->first();
                if ($user) {
                    $this->hold('link', $user->id, $candidate);
                    return redirect('/auth/login?oidc=link&redirect=%2Faccount%2Foidc');
                }
                $user = DB::transaction(function () use ($claims, $email, $candidate) {
                    $user = app(CreatesUsers::class)->create(['email' => $email, 'username' => 'oidc_'.strtolower(Str::random(16)),
                        'name_first' => mb_substr((string) ($claims['given_name'] ?? 'Panel'), 0, 100),
                        'name_last' => mb_substr((string) ($claims['family_name'] ?? 'User'), 0, 100),
                        'password' => Str::password(48), 'root_admin' => false]);
                    Identity::create([...$candidate, 'user_id' => $user->id, 'credentials' => null, 'groups' => [], 'verified_at' => 0]);
                    return $user;
                });
            }
            $this->hold('login', $user->id, $candidate);
            $result = app(CompletesLogins::class)->complete($user);
            if ($result->complete) {
                return redirect('/');
            }
            $session->put('oidc.checkpoint', $result->confirmationToken);
            return redirect('/auth/login?oidc=checkpoint');
        } catch (Throwable $e) {
            Log::notice('oidc.callback_failed', ['type' => $e::class]);
            return redirect(($flow['mode'] ?? '') === 'test' ? '/panel/oidc?connection=failed' : '/auth/login?oidc=failed');
        }
    }

    private function hold(string $purpose, int $user, array $candidate): void
    {
        // Only a random handle travels in the session, even with a cookie-backed session driver.
        $handle = Str::random(64);
        Cache::put('oidc:pending:'.$handle, Crypt::encrypt([$user, $candidate]), 300);
        $this->request->session()->put('oidc.'.$purpose, $handle);
    }

    private function finish(string $purpose, User $user): void
    {
        $handle = $this->request->session()->pull('oidc.'.$purpose);
        abort_unless(is_string($handle) && Cache::add('oidc:consumed:'.$handle, true, 300), 410);
        $sealed = Cache::pull('oidc:pending:'.$handle);
        abort_unless($sealed, 410);
        [$expected, $candidate] = Crypt::decrypt($sealed);
        abort_unless($expected === $user->id && $this->provider->setting('enabled')
            && $candidate['configuration'] === $this->provider->version(), 403);
        DB::transaction(function () use ($user, $candidate, $purpose) {
            User::lockForUpdate()->findOrFail($user->id);
            $identity = Identity::where('user_id', $user->id)->lockForUpdate()->first();
            abort_if($identity && $identity->identity_key !== $candidate['identity_key'], 409);
            // Linking or MFA can outlast a group change. Consult UserInfo again under the
            // same identity lock used by the poller before activating delayed grants.
            if ($candidate['credentials'] && ($purpose === 'link' || $this->request->is('auth/login/checkpoint')
                || ($identity && $identity->verified_at > $candidate['verified_at']))) {
                if ($candidate['credentials']['expires'] <= time()) {
                    $candidate['credentials'] = $this->provider->refresh($candidate['credentials']);
                }
                $claims = $this->provider->userInfo($candidate['credentials'], $candidate['subject']);
                $candidate['groups'] = $this->provider->groups($claims);
                $candidate['verified_at'] = time();
            }
            ($identity ?? new Identity(['user_id' => $user->id]))->fill($candidate)->save();
        });
        Log::info('oidc.'.$purpose, ['user' => $user->id]);
    }

    public function established(DirectLogin $event): void
    {
        $session = $this->request->session();
        $oidc = $session->has('oidc.login') && ($this->request->is('extensions/oidc/callback')
            || ($this->request->is('auth/login/checkpoint') && $session->get('oidc.checkpoint') !== null
                && $session->get('oidc.checkpoint') === $this->request->input('confirmation_token')));
        if ($oidc) {
            $this->finish('login', $event->user);
        }
        $session->forget(['oidc.login', 'oidc.checkpoint']);
        $session->put('oidc.proof', ['id' => $event->user->id, 'local' => !$oidc && $this->request->is('auth/login','auth/login/checkpoint'), 'at' => time()]);
    }

    public function recent(User $user, bool $local = false): bool
    {
        $proof = $this->request->hasSession() ? $this->request->session()->get('oidc.proof') : null;
        return $proof && $proof['id'] === $user->id && (!$local || $proof['local']) && $proof['at'] > time()-300;
    }

    public function confirm()
    {
        $user = $this->request->user();
        abort_unless($this->recent($user, true), 403);
        $this->finish('link', $user);
        return response()->noContent();
    }

    public function status()
    {
        $user = $this->request->user();
        $identity = Identity::where('user_id', $user->id)->first();
        $handle = $this->request->session()->get('oidc.link');
        $sealed = $handle ? Cache::get('oidc:pending:'.$handle) : null;
        $pending = $sealed ? Crypt::decrypt($sealed) : null;
        $subject = $pending && $pending[0] === $user->id ? $pending[1]['subject'] : null;
        return response()->json(['pending' => $subject !== null, 'subject' => $subject,
            'linked' => (bool) $identity, 'reconnect' => $identity && !$identity->credentials,
            'recent' => $this->recent($user, true), 'issuer' => $this->provider->setting('issuer')])->header('Cache-Control', 'no-store');
    }
}
