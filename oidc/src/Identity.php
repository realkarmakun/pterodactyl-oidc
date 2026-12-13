<?php

namespace Oidc;

use Illuminate\Database\Eloquent\Model;

final class Identity extends Model
{
    protected $table = 'ext_oidc_identities';
    protected $guarded = [];
    protected $hidden = ['credentials'];
    public $timestamps = false;

    protected static function booted(): void
    {
        static::updated(Revoke::membership(...));
    }

    protected function casts(): array
    {
        return ['credentials' => 'encrypted:array', 'groups' => 'array', 'verified_at' => 'integer'];
    }
}
