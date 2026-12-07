<?php

namespace Cwe470NamedFunctions;

use Illuminate\Http\Request;

use function Cwe470NamedFunctions\createFromInput as makeInput;
use function Cwe470NamedFunctions\Other\createSafe as otherSafe;

createFromInput($_GET['class']);
createFromInput(\stdClass::class);
makeInput($_COOKIE['class']);
otherSafe($_GET['class']);

function createFromInput(string $class): void
{
    $copy = $class;
    new $copy(); // Report: A caller passes request input.
}

function createFixed(string $class): void
{
    $class = \stdClass::class;
    new $class(); // No report: The parameter is replaced.
}

function createLaravel(string $class): void
{
    new $class(); // Report in Laravel: A caller passes request input.
}

function createNested(string $class): void
{
    createNestedTarget($class);
}

function createNestedTarget(string $class): void
{
    new $class(); // Report: Input passes through two calls.
}

function createSafe(string $class): void
{
    new $class(); // No report: All supported calls pass fixed values.
}

function throughClosure(string $class): void
{
    (function () use ($class): void {
        createFromClosure($class);
    })();
}

function createFromClosure(string $class): void
{
    new $class(); // Report: Input passes through a closure and a function.
}

function run(Request $request): void
{
    $value = $_POST['class'];
    createFixed($value);
    createNested(class: $value);
    $value = \stdClass::class;
    createSafe($value);
    createLaravel(...['class' => $request->input('class')]);
    createSafe(...[\stdClass::class]);
    throughClosure($_GET['class']);
}

function recurse(string $class): void
{
    recurse($class);
    new $class(); // Report: Recursion does not prevent detection.
}

recurse($_GET['class']);

namespace Cwe470NamedFunctions\Other;

function createSafe(string $class): void
{
    new $class(); // Report: The imported function receives request input.
}

function referenceParameter(string &$class): void
{
    new $class(); // No report: Reference parameters are not followed.
}

function unknownSpread(string $class): void
{
    new $class(); // No report: Array variables are not followed.
}

function firstClassOnly(string $class): void
{
    new $class(); // No report: Creating a callable does not invoke it.
}

$input = $_GET['class'];
referenceParameter($input);
$arguments = [$input];
unknownSpread(...$arguments);
$callback = firstClassOnly(...);

function closureLocal(): void
{
    $class = \stdClass::class;
    (function () use ($class): void {
        $class = $_GET['class'];
        closureLocalTarget($class);
    })();
}

function closureLocalTarget(string $class): void
{
    new $class(); // Report: The call uses the closure's local value.
}
