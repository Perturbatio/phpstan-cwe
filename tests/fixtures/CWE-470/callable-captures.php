<?php

namespace Cwe470CallableCaptures;

function snapshots(): void
{
    $class = \stdClass::class;
    $callback = function (string $other) use ($class): void {
        new $class(); // No report: The captured value is fixed.
        new $other(); // Report: One call passes request input.
        $class = $_GET['inner'];
    };
    $class = $_GET['later'];
    $callback($_GET['class']);
    $callback(\stdClass::class);

    $class = \stdClass::class;
    $reference = function () use (&$class): void {
        new $class(); // Report: The value changes before the call.
    };
    $class = $_POST['class'];
    $reference();
    $class = \stdClass::class;
    $reference();

    $unused = function (string $class): void {
        new $class(); // No report: The closure is not called.
    };
    $other = $unused;
    $unused = null;
    $other(\stdClass::class);

    $outer = function (string $class): void {
        $inner = function () use (&$class): void {
            new $class(); // Report: The nested call uses its outer closure value.
        };
        $inner();
    };
    $outer($_GET['nested']);

    $copiedOuter = function (string $class): void {
        $inner = function () use ($class): void {
            new $class(); // Report: The nested closure captures the call argument.
        };
        $class = \stdClass::class;
        $inner();
    };
    $copiedOuter($_GET['nestedCopy']);
    $copiedOuter(\stdClass::class);

    $original = function (string $class): void {
        new $class(); // Report: Only the alias is called with request input.
    };
    $alias = $original;
    $original = null;
    $alias($_GET['alias']);

    $deepOuter = function (string $class): void {
        $middle = function () use ($class): void {
            $inner = function () use ($class): void {
                new $class(); // Report: Captures retain the call argument across two closures.
            };
            $inner();
        };
        $middle();
    };
    $deepOuter($_GET['deep']);

    $safeOuter = function (string $class): void {
        $class = \stdClass::class;
        $safeInner = function () use ($class): void {
            new $class(); // No report: The captured value is fixed.
        };
        $safeInner();
    };
    $safeOuter($_GET['replaced']);
}
