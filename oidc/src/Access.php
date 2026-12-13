<?php

namespace Oidc;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as Query;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\Subuser;
use Pterodactyl\Models\User;

/**
 * Overlay the authenticated actor's grants for this request. Native rows always contain
 * only manual grants. Disabling the extension therefore withdraws all derived grants.
 */
final class Access
{
    private ?array $grants = null;
    private ?int $actorId = null;

    public function __construct(private Connection $provider, private Request $request) {}

    public function grants(User $user): array
    {
        if ($this->actorId === $user->id && $this->grants !== null) {
            return $this->grants;
        }
        $this->actorId = $user->id;
        $this->grants = ['admin' => false, 'servers' => [], 'expires' => 0];
        if (!$this->provider->setting('enabled')) {
            return $this->grants;
        }
        $identity = Identity::where('user_id', $user->id)->first();
        if (!$identity || $identity->verified_at <= time() - 900 || !$identity->groups
            || !hash_equals($identity->configuration, $this->provider->version())) {
            return $this->grants;
        }
        $this->grants['expires'] = $identity->verified_at + 900;
        $rows = DB::table('ext_oidc_mappings')->where('issuer_key', hash('sha256', $identity->issuer))
            ->whereIn('group_name', $identity->groups)->get();
        foreach ($rows as $row) {
            // Database collations may consider distinct directory group names equivalent.
            if (!in_array($row->group_name, $identity->groups, true)) {
                continue;
            }
            if ($row->server_id === null) {
                $this->grants['admin'] = true;
            } else {
                $server = (int) $row->server_id;
                $merged = array_merge($this->grants['servers'][$server] ?? [], json_decode($row->permissions, true, flags: JSON_THROW_ON_ERROR));
                $this->grants['servers'][$server] = array_values(array_unique($merged));
            }
        }
        return $this->grants;
    }

    public static function actor(): ?User
    {
        // SFTP credentials open an unbounded Wings session. Only native grants apply there.
        return !request()->route() || request()->is('api/remote/*')
            ? null : request()->user();
    }

    public static function boot(): void
    {
        User::retrieved(fn (User $u) => $u->mergeCasts(['root_admin' => AdminCast::class]));
        Subuser::retrieved(fn (Subuser $s) => $s->mergeCasts(['permissions' => PermissionsCast::class]));
        Subuser::addGlobalScope('oidc-memberships', function (Builder $builder) {
            $actor = self::actor();
            if ($actor && ($query = app(self::class)->memberships($actor))) {
                $builder->fromSub($query, 'subusers');
            }
        });
        Server::addGlobalScope('oidc-accessible-servers', function (Builder $builder) {
            // User::accessibleServers() uses a raw left join instead of the relation.
            foreach ($builder->getQuery()->joins ?? [] as $join) {
                if ($join->table !== 'subusers' || !($actor = self::actor())) {
                    continue;
                }
                $query = app(self::class)->memberships($actor);
                if ($query) {
                    $join->table = DB::raw('('.$query->toRawSql().') as subusers');
                }
            }
        });
    }

    private function memberships(User $user): ?Query
    {
        $servers = array_keys($this->grants($user)['servers']);
        if (!$servers) {
            return null;
        }
        // Exactly one synthetic row per mapped server without a manually assigned row.
        $virtual = DB::table('servers as s')->selectRaw('0 as id, ? as user_id, s.id as server_id, ? as permissions, null as created_at, null as updated_at', [$user->id, '[]'])
            ->whereIn('s.id', $servers)->where('s.owner_id', '!=', $user->id)
            ->whereNotExists(fn ($q) => $q->selectRaw('1')->from('subusers as m')
                ->whereColumn('m.server_id', 's.id')->where('m.user_id', $user->id));
        return DB::table('subusers')->select(['id','user_id','server_id','permissions','created_at','updated_at'])->unionAll($virtual);
    }
}
