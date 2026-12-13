<?php

namespace Oidc;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\Rule;
use Pterodactyl\Models\Server;
use Pterodactyl\Services\Servers\SubuserPermissionCatalog;

final class Mappings
{
    public function __construct(private Connection $provider, private SubuserPermissionCatalog $catalog) {}

    private function query()
    {
        return DB::table('ext_oidc_mappings')->where('issuer_key', hash('sha256', $this->provider->setting('issuer')));
    }

    private function permissions(): array
    {
        return array_values(array_diff($this->catalog->keys(), ['file.sftp']));
    }

    public function index()
    {
        return response()->json(['callback' => $this->provider->callback(), 'servers' => Server::orderBy('name')->get(['id','name']),
            'permissions' => $this->permissions(), 'mappings' => $this->query()->orderBy('group_name')->get()
                ->map(fn ($r) => ['id' => $r->id, 'group' => $r->group_name, 'server' => $r->server_id,
                    'permissions' => json_decode($r->permissions, true)])]);
    }

    public function save(Request $r, Login $login)
    {
        abort_unless($r->user()->root_admin && $login->recent($r->user()), 403, 'Sign in again before changing mappings.');
        $data = $r->validate(['group' => ['required','string','max:255'], 'target' => ['required',Rule::in(['server','admin'])],
            'server' => ['required_if:target,server','nullable','integer','exists:servers,id'],
            'permissions' => ['required_if:target,server','array'], 'permissions.*' => ['string',Rule::in($this->permissions())],
            'confirm_admin' => ['accepted_if:target,admin']]);
        $server = $data['target'] === 'admin' ? null : (int) $data['server'];
        $issuer = $this->provider->setting('issuer');
        abort_unless($issuer, 422, 'Configure the issuer first.');
        $key = hash('sha256', serialize([$issuer,$data['group'],$server]));
        $existing = $this->query()->where('mapping_key', $key)->first();
        DB::table('ext_oidc_mappings')->upsert([['mapping_key' => $key, 'issuer_key' => hash('sha256',$issuer),
            'group_name' => $data['group'], 'server_id' => $server,
            'permissions' => json_encode($server ? array_values(array_unique($data['permissions'])) : [], JSON_THROW_ON_ERROR)]],
            ['mapping_key'], ['permissions']);
        if ($existing && array_diff(json_decode($existing->permissions, true), $data['permissions'] ?? [])) {
            Revoke::mapping($issuer, $data['group'], $server);
        }
        Log::info('oidc.mapping_saved', ['actor' => $r->user()->id,'mapping' => $key,'target' => $data['target']]);
        return response()->noContent();
    }

    public function remove(int $id, Request $r, Login $login)
    {
        abort_unless($r->user()->root_admin && $login->recent($r->user()), 403);
        $mapping = $this->query()->where('id', $id)->first();
        abort_unless($mapping && $this->query()->where('id', $id)->delete(), 404);
        Revoke::mapping($this->provider->setting('issuer'), $mapping->group_name, $mapping->server_id);
        Log::info('oidc.mapping_deleted', ['actor' => $r->user()->id,'mapping' => $id]);
        return response()->noContent();
    }
}
