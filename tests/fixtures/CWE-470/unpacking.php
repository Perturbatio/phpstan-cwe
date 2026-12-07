<?php

use Illuminate\Http\Request;

function unpackedArguments(Request $request): void
{
    (function ($first, $class): void {
        new $first(); // No report: The first argument is fixed.
        new $class(); // Report: The second argument is request input.
    })(...[stdClass::class, $_GET['class']]);

    (function ($class): void {
        new $class(); // Report in Laravel: The named argument is request input.
    })(...['class' => $request->input('class')]);

    (function ($class): void {
        new $class(); // No report: The unpacked argument is fixed.
    })(...[stdClass::class]);

    (function ($class): void {
        new $class(); // No report: The unpacked array is not known.
    })(...$unknown);
}
