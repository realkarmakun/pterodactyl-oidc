<?php

use Illuminate\Support\Facades\Route;
use Oidc\Login;

Route::get('/account', [Login::class, 'status'])->name('status');
Route::post('/link', fn (Login $login) => $login->start('link'))->middleware('throttle:10,1')->name('link');
Route::post('/test', fn (Login $login) => $login->start('test'))->middleware('throttle:10,1')->name('test');
Route::post('/confirm', [Login::class, 'confirm'])->middleware('throttle:10,1')->name('confirm');
