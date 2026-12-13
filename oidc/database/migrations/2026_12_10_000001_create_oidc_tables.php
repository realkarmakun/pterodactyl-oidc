<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration {
    public function up(): void
    {
        Schema::create('ext_oidc_identities', function (Blueprint $t) {
            $t->id();
            $t->unsignedInteger('user_id')->unique();
            $t->foreign('user_id')->references('id')->on('users')->cascadeOnDelete();
            $t->char('identity_key', 64)->unique();
            $t->text('issuer');
            $t->string('subject', 255);
            $t->char('configuration', 64);
            $t->text('credentials')->nullable();
            $t->json('groups');
            $t->unsignedBigInteger('verified_at')->default(0);
        });
        Schema::create('ext_oidc_mappings', function (Blueprint $t) {
            $t->id();
            $t->char('issuer_key', 64);
            $t->string('group_name', 255);
            $t->char('mapping_key', 64)->unique();
            $t->unsignedInteger('server_id')->nullable();
            $t->foreign('server_id')->references('id')->on('servers')->cascadeOnDelete();
            $t->json('permissions');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('ext_oidc_mappings');
        Schema::dropIfExists('ext_oidc_identities');
    }
};
