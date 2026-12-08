<?php

namespace Cwe470UncertainUnpacking;

use Illuminate\Http\Request;

function checkUncertainArrays(Request $request, array $unknown): void
{
    $input = $_GET['callback'];
    $arguments = [$input];
    $input = 'strlen';
    \call_user_func(...$arguments); // Report: The array contains input that may select the callback.
    $arguments = ['strlen', $_POST['argument']];
    \call_user_func(...$arguments); // Report: Input in a forwarded argument can cause a finding.
    $arguments = ['strlen'];
    \call_user_func(...$arguments); // No report: The array has no known input.
    \call_user_func(...$unknown); // No report: The array has no known input.
    $arguments = [$request->input('callback')];
    \call_user_func(...$arguments); // Report in Laravel: The array contains request input.
    call_user_func(...$arguments); // No report: This is not the built-in helper.
}

function call_user_func(mixed ...$arguments): void
{
}
