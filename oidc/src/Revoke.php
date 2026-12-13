<?php

namespace Oidc;

use Illuminate\Support\Facades\DB;
use Pterodactyl\Jobs\RevokeSftpAccessJob;
use Pterodactyl\Models\Node;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\User;

final class Revoke
{
    public static function clear(): void
    {
        (new \Pterodactyl\Services\Extensions\ExtensionSettings('oidc'))->set('generation', bin2hex(random_bytes(16)));
        Identity::whereNotNull('credentials')->select('id')->lazyById()->each(function ($row) {
            DB::transaction(function () use ($row) {
                $identity = Identity::lockForUpdate()->find($row->id);
                $identity?->update(['credentials' => null, 'groups' => [], 'verified_at' => 0]);
            });
        });
    }

    /** Invalidate credentials already delivered to Wings when directory groups disappear. */
    public static function membership(Identity $identity): void
    {
        $lost = array_diff($identity->getOriginal('groups') ?? [], $identity->groups);
        if (!$lost) {
            return;
        }
        $targets = DB::table('ext_oidc_mappings')->where('issuer_key', hash('sha256', $identity->issuer))
            ->whereIn('group_name', $lost)->get()->filter(fn ($row) => in_array($row->group_name, $lost, true))
            ->pluck('server_id')->unique();
        foreach ($targets as $target) {
            self::disconnect($identity->user_id, $target);
            if ($target === null) {
                break;
            }
        }
    }

    /** Invalidate active connections for current members of a removed or reduced mapping. */
    public static function mapping(string $issuer, string $group, ?int $server): void
    {
        Identity::where('issuer', $issuer)->where('verified_at', '>', time()-900)->lazyById()
            ->each(function (Identity $identity) use ($issuer, $group, $server) {
                if ($identity->issuer === $issuer && in_array($group, $identity->groups, true)) {
                    self::disconnect($identity->user_id, $server);
                }
            });
    }

    private static function disconnect(int $userId, ?int $serverId): void
    {
        $uuid = User::whereKey($userId)->value('uuid');
        if (!$uuid) {
            return;
        }
        $targets = $serverId === null ? Node::query() : Server::whereKey($serverId);
        foreach ($targets->lazyById() as $target) {
            RevokeSftpAccessJob::dispatch($uuid, $target)->afterCommit();
        }
    }
}
