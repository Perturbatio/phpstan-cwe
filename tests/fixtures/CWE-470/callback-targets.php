<?php

namespace Cwe470CallbackTargets;

use Illuminate\Http\Request;

function call_user_func(mixed $callback): void
{
}

function execute(Request $request, object $handler): void
{
    \call_user_func($_GET['function']); // Report: Input selects the callable.
    \call_user_func_array(callback: $_POST['function'], args: []); // Report: Input selects the callable.
    \forward_static_call($_GET['function']); // Report: Input selects the callable.
    \forward_static_call_array($_POST['function'], []); // Report: Input selects the callable.
    \call_user_func([$_GET['class'], $_POST['method']]); // Report twice: Input selects the class and method.
    \call_user_func([$handler, $_GET['method']]); // Report: Input selects the method.
    \call_user_func([Handler::class, 'run'], $_GET['argument']); // No report: Input is an argument.
    \call_user_func($request->input('function')); // Report in Laravel: Input selects the callable.
    call_user_func($_GET['function']); // No report: This is not the built-in helper.
    \call_user_func(...); // No report: This creates a callable.
    $callback = $_GET['function'];
    \call_user_func($callback); // Report: An assignment passes input.
    $functions = ['run' => 'strlen', 'other' => 'trim'];
    $callback = $functions[$_GET['action']] ?? 'strlen';
    $callback(); // No report: The function map is fixed.
    \call_user_func($callback, $_GET['argument']); // No report: The callable is fixed.
    \call_user_func(['run' => 'strlen'][$_GET['action']] ?? 'trim'); // No report: The callable map is fixed.
    $changed = ['run' => 'strlen'];
    $changed['run'] = $_POST['function'];
    ($changed[$_GET['action']] ?? 'strlen')(); // Report: The map can change.
    new $callback(); // Report: A function map does not prove a class is approved.
    passCallback($_GET['function']);
}

function passCallback(string $callback): void
{
    \call_user_func($callback); // Report: A call passes input.
}

function extraCases(object $handler): void
{
    $methodNames = ['run' => 'run'];
    \call_user_func([$handler, $methodNames[$_GET['action']] ?? 'run']); // No report: The method map is fixed.
    \call_user_func([1 => $_GET['method'], 0 => Handler::class]); // Report: Input selects the method.
    $callback = $_GET['function'];
    $callback .= ['run' => 'strlen'][$_GET['action']] ?? 'trim';
    \call_user_func($callback); // Report: Input remains in the callable.
    \call_user_func_array('strlen', [$_GET['argument']]); // No report: Input is an argument.
    \call_user_func([0 => Handler::class, 1 => 'run']); // No report: Both selectors are fixed.
    \call_user_func(...[$_GET['function']]); // Report: Input selects the unpacked callable.
    \call_user_func([$_GET['function']]); // Report: An unsupported array contains input.
    $callbackClasses = ['handler' => Handler::class];
    \call_user_func([$callbackClasses[$_GET['class']] ?? Handler::class, $_POST['method']]); // Report: Only the method is controlled.
    \call_user_func([Handler::class, [Handler::class][$_GET['method']] ?? Handler::class]); // Report: A class map does not approve the method.
    forward_static_call($_GET['function']); // Report: The namespace does not define this helper.
}

class Handler
{
    public static function run(): void
    {
    }
}
