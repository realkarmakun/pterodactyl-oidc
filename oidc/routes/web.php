<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use Oidc\Login;

Route::post('/start', fn (Login $login) => $login->start('login'))->middleware('throttle:20,1')->name('start');
Route::get('/callback', [Login::class, 'callback'])->middleware('throttle:40,1')->name('callback');
Route::get('/checkpoint', function (Request $r) {
    $checkpoint = $r->session()->get('oidc.checkpoint');
    abort_unless($checkpoint, 410);
    return response()->json(['token' => $checkpoint])->header('Cache-Control', 'no-store');
})->name('checkpoint');
