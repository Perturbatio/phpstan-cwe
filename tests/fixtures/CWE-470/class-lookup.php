<?php

namespace Cwe470ClassLookup;

use Illuminate\Http\Request;
use ReflectionClass as Inspector;
use ReflectionMethod as MethodInspector;

function checkClasses(Request $request, bool $autoload): void
{
    $class = $_GET['class'];
    new Inspector($class); // Report: The lookup may autoload a class.
    new MethodInspector(method: 'run', objectOrMethod: $_POST['class']); // Report: The class may autoload.
    new MethodInspector(\stdClass::class, $_GET['method']); // No report: The method does not select a class.
    new Inspector(new \stdClass()); // No report: The object already exists.
    new \ReflectionFunction($_GET['function']); // No report: This does not autoload a class.
    \class_exists($class); // Report: Autoload is enabled by default.
    interface_exists(interface: $_GET['class'], autoload: true); // Report: Autoload is enabled.
    trait_exists($_GET['class'], false); // No report: Autoload is disabled.
    enum_exists($_GET['class']); // Report: Autoload is enabled by default.
    is_a($_GET['class'], \stdClass::class); // No report: Strings are disabled by default.
    is_a($_GET['class'], \stdClass::class, true); // Report: Strings are enabled.
    is_subclass_of($_GET['class'], \stdClass::class); // Report: Strings are enabled by default.
    is_subclass_of($_GET['class'], \stdClass::class, false); // No report: Strings are disabled.
    \class_exists($_GET['class'], $autoload); // Report: Autoload may be enabled.
    \class_exists(\stdClass::class, $_GET['option']); // No report: The option does not select the class.
    \class_exists($request->input('class')); // Report in Laravel: Autoload may run.
    $map = ['fixed' => \stdClass::class];
    \class_exists($map[$_GET['class']] ?? \stdClass::class); // No report: The map selects a fixed class.
    new Inspector($map[$_GET['class']] ?? \stdClass::class); // No report: The map selects a fixed class.
    \Cwe470ClassLookup\class_exists($_GET['class']); // No report: This is not the built-in function.
    \class_exists(...); // No report: This creates a callable.
    \class_exists(...[$class]); // No report: Unpacked lookup arguments are not supported.
    lookupClass($_POST['class']);
}

function lookupClass(string $class): void
{
    \class_exists($class); // Report: A call passes request input.
}

function class_exists(string $class): bool
{
    return false;
}
