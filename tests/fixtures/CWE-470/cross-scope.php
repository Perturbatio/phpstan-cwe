<?php

use Illuminate\Http\Request;

function crossScopeCases(Request $request): void
{
    $class = $_GET['class'];
    $arrow = fn () => new $class(); // Report: The arrow captures request input.
    $shadowed = fn ($class) => new $class(); // No report: The parameter hides the capture.
    $class = stdClass::class;
    $fixed = fn () => new $class(); // No report: The capture is fixed.
    (function ($name): void {
        new $name(); // Report: The argument is request input.
    })($_POST['class']);
    (function ($name): void {
        new $name(); // No report: The argument is fixed.
    })(stdClass::class);
    (fn ($target) => new $target())(target: $request->input('class')); // Report in Laravel: The named argument is request input.
    (function ($first, $second): void {
        new $first(); // No report: The first argument is fixed.
        new $second(); // Report: The second argument is request input.
    })(second: $_COOKIE['class'], first: stdClass::class);
    $class = $_GET['class'];
    (function ($name): void {
        new $name(); // Report: The argument copies a request value.
    })($class);
    $class = stdClass::class;
    (function ($name): void {
        new $name(); // No report: The argument copies a fixed value.
    })($class);
}
