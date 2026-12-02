<?php

use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Storage;

function checkLaravelPaths(Filesystem $filesystem): void
{
    File::get(request('file'));
    $path = request()->input('path');
    File::put($path, 'contents');
    $filesystem->delete(request()->input('delete'));
    File::copy(request()->input('from'), request()->input('to'));
    File::get(__DIR__ . '/files/guide.txt');
    Storage::disk('local')->get(request()->input('stored-path'));
    file_get_contents(request()->input('native-path'));
}

Route::get('files/{file}', function ($file) {
    $path = $_GET['file'] ?? '';
    if (!file_exists($path)) {
        abort(404);
    }

    return response()->file($path);
})->where('file', '.*');

Route::get('files/{file}', function ($file) {
    if (!file_exists($file)) {
        abort(404);
    }

    return response()->file($file);
})->where('file', '.*');
