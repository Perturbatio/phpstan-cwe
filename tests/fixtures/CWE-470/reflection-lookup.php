<?php

namespace Cwe470ReflectionLookup;

use Illuminate\Http\Request;
use ReflectionParameter as ParameterInspector;
use ReflectionProperty as PropertyInspector;

function inspectTargets(Request $request): void
{
    $class = $_GET['class'];
    new PropertyInspector($class, 'name'); // Report: The class lookup may autoload.
    new PropertyInspector(property: 'name', class: $_POST['class']); // Report: The class lookup may autoload.
    new ParameterInspector([$class, 'run'], 0); // Report: The class lookup may autoload.
    new ParameterInspector(param: 0, function: [1 => 'run', 0 => $_GET['class']]); // Report: The class lookup may autoload.
    new ParameterInspector([$request->input('class'), 'run'], 0); // Report in Laravel: The class lookup may autoload.
    new PropertyInspector($request->input('class'), 'name'); // Report in Laravel: The class lookup may autoload.
    new PropertyInspector(\stdClass::class, $_GET['property']); // No report: The property does not select a class.
    new ParameterInspector([\stdClass::class, $_GET['method']], $_GET['parameter']); // No report: The class is fixed.
    new ParameterInspector($_GET['function'], 0); // No report: A function name is not a class lookup.
    new ParameterInspector([new Example($_GET['argument']), 'run'], 0); // No report: The object already exists.
    new PropertyInspector(new Example($_GET['argument']), 'name'); // No report: The object already exists.
    $map = ['fixed' => \stdClass::class];
    new PropertyInspector($map[$_GET['class']] ?? \stdClass::class, 'name'); // No report: The map selects a fixed class.
    new ParameterInspector([$map[$_GET['class']] ?? \stdClass::class, 'run'], 0); // No report: The map selects a fixed class.
    new ParameterInspector([$class], 0); // No report: The callable array has no method.
    new ParameterInspector(['class' => $class, 'method' => 'run'], 0); // No report: The callable keys are not supported.
    new ParameterInspector(...[[$class, 'run'], 0]); // No report: Unpacked constructor arguments are not supported.
    inspectProperty($_POST['class']);
    $closure = function () use ($class): void {
        new ParameterInspector([$class, 'run'], 0); // Report: The closure captures request input.
    };
    $closure();
}

function inspectProperty(string $class): void
{
    new PropertyInspector($class, 'name'); // Report: A call passes request input.
}

class Example
{
    public function __construct(mixed $value)
    {
    }
}
