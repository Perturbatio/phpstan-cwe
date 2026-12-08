<?php

namespace Cwe470FunctionTargets;

use Illuminate\Http\Request;

function invoke(string $target): void
{
    $target(); // Report: Request input selects the function.
}

function examples(Request $request): void
{
    $target = $_GET['function'];
    $copy = $target;
    $copy(); // Report: The copy selects the function.
    $target = 'strlen';
    $target($_POST['argument']); // No report: Input is an argument.
    ($_GET['function'])(); // Report: Request input selects the function.
    $target = $request->input('function');
    $target(); // Report in Laravel: Request input selects the function.
    invoke($_POST['function']);
    invoke('strlen');

    $target = $_POST['function'];
    $callback = function () use ($target): void {
        $target(); // Report: The closure captures the function name.
    };
    $callback();
    $target = 'strlen';
    $safe = $target(...); // No report: This creates a callable.
    $direct = $_GET['function'];
    $firstClass = $direct(...); // No report: This creates a callable.
    (function (string $argument): void {
    })($_GET['argument']); // No report: The target is a closure.
    strlen($_GET['argument']); // No report: The function is fixed.

    ($request->input('function'))(); // Report in Laravel: Request input selects the function.
    ($_POST['function'])(argument: 'value'); // Report: Request input selects the function.
    $callback = fn (string $value) => $value;
    $callback($_GET['argument']); // No report: The closure is fixed.
    $target = $_GET['function'];
    $target = 'strlen';
    $target(); // No report: A fixed assignment replaces request input.
    $target = $_GET['function'];
    if (is_callable($target)) {
        $target(); // Report: The type check does not approve the function.
    }
}
