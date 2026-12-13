<?php

namespace Oidc;

use DomainException;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

final class Poll extends Command
{
    protected $signature = 'oidc:poll';
    protected $description = 'Refresh group membership for linked OIDC identities';

    public function handle(Connection $provider): int
    {
        if (!$provider->setting('enabled')) {
            return self::SUCCESS;
        }
        Identity::query()->whereNotNull('credentials')->where('verified_at', '<=', time() - 300)
            ->chunkById(50, function ($identities) use ($provider) {
                foreach ($identities as $identity) {
                    try {
                        $this->pollOne($identity->id, $provider);
                    } catch (Throwable $e) {
                        Log::warning('oidc.poll_failed', ['identity' => $identity->id, 'type' => $e::class]);
                    }
                }
            });
        return self::SUCCESS;
    }

    public function pollOne(int $id, Connection $provider): void
    {
        // Serialize polling, browser reconnects and rotating refresh tokens per identity.
        DB::transaction(function () use ($id, $provider) {
            $identity = Identity::lockForUpdate()->find($id);
            if (!$identity || !$identity->credentials || $identity->verified_at > time() - 300) {
                return;
            }
            try {
                throw_unless(hash_equals($identity->configuration, $provider->version()), CredentialRejected::class);
                $credentials = $identity->credentials;
                if ($credentials['expires'] <= time() + 30) {
                    $credentials = $provider->refresh($credentials);
                    $identity->credentials = $credentials;
                }
                $claims = $provider->userInfo($credentials, $identity->subject);
                $identity->groups = $provider->groups($claims);
                $identity->verified_at = time();
            } catch (DomainException $e) {
                $identity->groups = [];
                $identity->verified_at = 0;
                $identity->credentials = null;
                Log::notice('oidc.reconnect_required', ['user' => $identity->user_id]);
            } catch (Throwable $e) {
                // Commit any newly rotated refresh token even if UserInfo is temporarily unavailable.
                Log::warning('oidc.userinfo_unavailable', ['identity' => $id, 'type' => $e::class]);
            }
            $identity->save();
        });
    }
}
