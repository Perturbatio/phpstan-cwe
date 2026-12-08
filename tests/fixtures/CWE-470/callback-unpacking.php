<?php

namespace Cwe470CallbackUnpacking;

use Illuminate\Http\Request;

function checkCallbacks(Request $request, array $arguments): void
{
    \call_user_func(...[$_GET['function']]); // Report: Input selects the callable.
    \call_user_func_array(...['callback' => $_POST['function'], 'args' => []]); // Report: Input selects the named callable.
    \forward_static_call(...[[$_GET['class'], $_POST['method']]]); // Report twice: Input selects the class and method.
    \forward_static_call_array(...[['Handler', $_GET['method']], []]); // Report: Input selects the method.
    \call_user_func(...[$request->input('function')]); // Report in Laravel: Input selects the callable.
    \call_user_func(...['strlen', $_GET['argument']]); // No report: Input is an argument.
    \call_user_func(...[['run' => 'strlen'][$_GET['action']] ?? 'trim']); // No report: The map is fixed.
    $callback = $_GET['function'];
    \call_user_func(...[$callback]); // Report: An assignment passes input.
    \call_user_func(...$arguments); // No report: Array variables are not supported.
    \call_user_func(...[...[$_GET['function']]]); // Report: Input selects the unpacked callable.
    \call_user_func(...['0' => $_GET['function']]); // Report: Input selects the unpacked callable.
    \call_user_func(...); // No report: This creates a callable.
    call_user_func(...[$_GET['function']]); // No report: This is not the built-in helper.
    invokeCallback($_POST['function']);
}

function invokeCallback(string $callback): void
{
    \call_user_func(...[$callback]); // Report: A call passes input.
}

function call_user_func(mixed $callback): void
{
}
