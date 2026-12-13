<?php

use Illuminate\Support\Facades\Route;
use Oidc\Mappings;

Route::get('/mappings', [Mappings::class, 'index'])->name('index');
Route::post('/mappings', [Mappings::class, 'save'])->name('save');
Route::delete('/mappings/{id}', [Mappings::class, 'remove'])->whereNumber('id')->name('remove');
