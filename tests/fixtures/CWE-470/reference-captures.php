<?php

use Illuminate\Http\Request;

function referenceCaptures(Request $request): void
{
    $class = $_GET['class'];
    (function () use (&$class): void {
        new $class(); // Report: The immediate call captures request input by reference.
    })();

    $class = stdClass::class;
    (function () use (&$class): void {
        new $class(); // No report: The captured value is fixed.
    })();

    $class = $request->input('class');
    (function () use (&$class): void {
        new $class(); // Report in Laravel: The captured value is request input.
    })();

    $class = $_POST['class'];
    $callback = function () use (&$class): void {
        new $class(); // No report: Deferred reference captures are not tracked.
    };
    $class = stdClass::class;
    $callback();

    $class = $_GET['class'];
    $class = stdClass::class;
    (function () use (&$class): void {
        new $class(); // No report: The value changed before the call.
    })();

    $class = $_GET['class'];
    (function () use (&$class): void {
        $class = stdClass::class;
        new $class(); // No report: The value changed inside the closure.
    })();

    $class = stdClass::class;
    (function () use (&$class): void {
        new $class(); // No report: Later changes do not affect this call.
    })();
    $class = $_GET['class'];
}
