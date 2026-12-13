<?php

namespace Oidc;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Database\Eloquent\Model;

final class PermissionsCast implements CastsAttributes
{
    public function get(Model $model, string $key, mixed $value, array $attributes): array
    {
        $manual = json_decode($value ?? '[]', true) ?? [];
        $actor = Access::actor();
        if (!$actor || (int) $model->user_id !== $actor->id) {
            return $manual;
        }
        $managed = app(Access::class)->grants($actor)['servers'][$model->server_id] ?? [];
        return array_values(array_unique(array_merge($manual, $managed)));
    }

    public function set(Model $model, string $key, mixed $value, array $attributes): string
    {
        return json_encode($value, JSON_THROW_ON_ERROR);
    }
}
