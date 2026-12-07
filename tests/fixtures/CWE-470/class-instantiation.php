<?php

use Illuminate\Http\Request;

function createObjects(Request $request): void
{
    new ($_GET['class'])(); // Report: Request input selects a class.
    $class = $_POST['class'];
    $copy = $class;
    new $copy(1, 2); // Report: The copy selects the class.
    $class = stdClass::class;
    new $class(); // No report: The assignment replaced the request value.
    new stdClass(); // No report: The class name is fixed.
    new stdClass($_GET['argument']); // No report: The input is not the class name.
    $class = request('class');
    new $class(); // Report in Laravel: The request helper selects the class.
    $class = $request->input('class');
    new $class(); // Report in Laravel: The request object selects the class.
    $class = $_COOKIE['class'];
    $class .= 'Suffix';
    new $class(); // Report: The concatenation keeps the request value.
    $callback = function () use ($class): void {
        new $class(); // Report: The closure captures the request value.
    };
    $laravelClass = $request->input('class');
    $laravelCallback = function () use ($laravelClass): void {
        new $laravelClass(); // Report in Laravel: The closure captures request input.
    };
}
