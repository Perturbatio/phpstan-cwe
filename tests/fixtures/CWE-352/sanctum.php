<?php

use Illuminate\Support\Facades\Route;

Route::post('/sanctum', fn () => null)->middleware('auth:sanctum'); // Report: Check the Sanctum configuration.
Route::post('/other', fn () => null)->middleware('auth:api'); // Report: This route has no recognised CSRF protection.
Route::post('/protected', fn () => null)->middleware(['auth:sanctum', 'web']); // No report: The web group has CSRF protection.
