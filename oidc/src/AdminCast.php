<?php

namespace Oidc;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Database\Eloquent\Model;

final class AdminCast implements CastsAttributes
{
    public function get(Model $model, string $key, mixed $value, array $attributes): bool
    {
        return (bool) $value || (Access::actor() === $model && app(Access::class)->grants($model)['admin']);
    }

    public function set(Model $model, string $key, mixed $value, array $attributes): bool
    {
        return (bool) $value;
    }
}
