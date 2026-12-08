<?php

function closureCases(): void
{
    $class = $_GET['class'];
    $unsafe = function () use ($class): void {
        new $class(); // Report: The closure captures request input.
        $inner = function () use ($class): void {
            new $class(); // Report: The nested closure captures request input.
        };
        $class = stdClass::class;
        new $class(); // No report: The local assignment replaced the capture.
    };
    $class = stdClass::class;
    $safe = function () use ($class): void {
        new $class(); // No report: The capture uses the fixed assignment.
    };
    $class = $_POST['class'];
    $reference = function () use (&$class): void {
        new $class(); // No report: Reference captures are not tracked.
    };
    $class = stdClass::class;
}

function separateScope(): void
{
    new $class(); // No report: Another function has its own scope.
}
