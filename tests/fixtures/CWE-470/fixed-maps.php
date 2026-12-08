<?php

use Illuminate\Http\Request;

function fixedMaps(Request $request): void
{
    $classes = ['one' => stdClass::class, 'two' => DateTime::class];
    $class = $classes[$_GET['class']] ?? stdClass::class;
    new $class(); // No report: Every map value and the fallback are fixed.
    new ($classes[$request->input('class')] ?? stdClass::class)(); // No report: The Laravel key selects a fixed class.
    new (['one' => stdClass::class][$_GET['class']] ?? DateTime::class)(); // No report: The literal map is fixed.

    $mutable = ['one' => stdClass::class];
    $mutable['one'] = $_POST['class'];
    $class = $mutable[$_GET['class']] ?? stdClass::class;
    new $class(); // Report: The map can change.

    $unknown = ['one' => $_GET['class']];
    $class = $unknown[$_POST['key']] ?? stdClass::class;
    new $class(); // Report: A map value is not fixed.

    $fallbackMap = ['one' => stdClass::class];
    $class = $fallbackMap[$_GET['key']] ?? $_POST['fallback'];
    new $class(); // Report: The fallback is not fixed.

    $aliased = ['one' => stdClass::class];
    $alias = &$aliased;
    $alias['one'] = $_GET['class'];
    $class = $aliased[$_POST['key']] ?? stdClass::class;
    new $class(); // Report: A reference can change the map.

    $passed = ['one' => stdClass::class];
    fixedMapTarget($passed[$_GET['class']] ?? stdClass::class);
    (function (string $value): void {
        new $value(); // No report: The map passed a fixed class.
    })($passed[$_GET['class']] ?? stdClass::class);
    $callback = function (string $value): void {
        new $value(); // No report: The map passed a fixed class.
    };
    $callback($passed[$_GET['class']] ?? stdClass::class);
}

function fixedMapTarget(string $class): void
{
    new $class(); // No report: The map passed a fixed class.
}
