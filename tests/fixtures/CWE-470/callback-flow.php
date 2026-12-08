<?php

namespace Cwe470CallbackFlow;

use Illuminate\Http\Request;

function createObject(string $class): void
{
    new $class(); // Report: A helper passes input.
}

function run(Request $request): void
{
    \call_user_func(__NAMESPACE__ . '\\createObject', $_GET['class']);
    \call_user_func_array('Cwe470CallbackFlow\\createObject', ['class' => $_POST['class']]);
    \forward_static_call('Cwe470CallbackFlow\\createObject', $request->input('class'));
    \forward_static_call_array('Cwe470CallbackFlow\\createObject', [\stdClass::class]);
    $callback = function (string $class): void {
        new $class(); // Report: A helper passes input to a closure.
    };
    \call_user_func($callback, $_GET['class']);
    \call_user_func([Handler::class, 'create'], $_POST['class']);
    $handler = new Handler();
    \call_user_func_array([$handler, 'create'], [$_GET['class']]);
}

final class Handler
{
    public static function create(string $class): void
    {
        new $class(); // Report: A helper passes input to a method.
    }

    public function unusedTarget(string $class): void
    {
        new $class(); // No report: The shadowed helper does not invoke this function.
    }

    public function call_user_func(string $callback, string $class): void
    {
    }

    public function checkShadow(): void
    {
        call_user_func('Cwe470CallbackFlow\\unusedTarget', $_GET['class']); // No report: This is not the built-in helper.
    }
}
