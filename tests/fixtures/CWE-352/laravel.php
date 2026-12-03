<?php

use Illuminate\Support\Facades\Route;

Route::post('/open', fn () => null);
Route::post('/auth', fn () => null)->middleware('auth');
Route::post('/alias-protected', fn () => null)->middleware('csrf');
Route::get('/read', fn () => null);
Route::middleware('web')->group(function (): void {
    Route::delete('/grouped', fn () => null);
});
Route::middleware('web')->withoutMiddleware('web')->post('/excluded', fn () => null);
