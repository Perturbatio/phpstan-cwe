<?php

namespace Cwe470Reflection;

use Illuminate\Http\Request;
use ReflectionClass as ClassInspector;
use ReflectionFunction as FunctionInspector;
use ReflectionMethod as MethodInspector;

function reflectTargets(Request $request): void
{
    $class = new ClassInspector($_GET['class']);
    $copy = $class;
    $copy->newInstance(); // Report: Request input selects the class.
    $class->newInstanceArgs([]); // Report: Request input selects the class.
    $class->newInstanceWithoutConstructor(); // Report: Request input selects the class.
    $class = new ClassInspector(\stdClass::class);
    $class->newInstance($_GET['argument']); // No report: Input is a constructor argument.
    (new ClassInspector($_POST['class']))->newInstance(); // Report: Request input selects the class.

    $function = new FunctionInspector($_GET['function']);
    $function->invoke(); // Report: Request input selects the function.
    $function->invokeArgs([]); // Report: Request input selects the function.
    $function = new FunctionInspector('strlen');
    $function->invoke($_GET['argument']); // No report: Input is a function argument.

    $method = new MethodInspector($_GET['class'], 'run');
    $method->invoke(null); // Report: Request input selects the class.
    $method = new MethodInspector(\stdClass::class, $_POST['method']);
    $method->invokeArgs(null, []); // Report: Request input selects the method.
    $method = new MethodInspector(\stdClass::class, 'run');
    $method->invoke(null, $_GET['argument']); // No report: Input is a method argument.

    $class = new ClassInspector($request->input('class'));
    $class->newInstance(); // Report in Laravel: Request input selects the class.
    $class->getName(); // No report: This does not create an object.
    $class->newInstance(...); // No report: This creates a callable.

    $target = $_POST['function'];
    $inner = function () use ($target): void {
        $reflection = new FunctionInspector($target);
        $reflection->invoke(); // Report: The closure captures the function name.
    };
    $inner();
    invokeReflected($_GET['class']);
    invokeReflected(\stdClass::class);

    $notReflection = new LocalReflection();
    $notReflection->invoke($_GET['argument']); // No report: This is not a reflection object.
    new ClassInspector($_GET['unused']); // Report: This lookup may trigger autoloading.

    $map = ['fixed' => \stdClass::class];
    $class = new ClassInspector($map[$_GET['class']] ?? \stdClass::class);
    $class->newInstance(); // No report: The map selects a fixed class.
    $method = new MethodInspector(new ExampleObject($_GET['argument']), 'run');
    $method->invoke(null); // No report: The object's constructor argument does not select the method.
}

function invokeReflected(string $class): void
{
    $reflection = new ClassInspector($class);
    $reflection->newInstance(); // Report: A call passes request input.
}

class LocalReflection
{
    public function invoke(mixed $value): void
    {
    }

}

class ExampleObject
{
    public function __construct(mixed $value)
    {
    }

    public function run(): void
    {
    }
}

function additionalReflectionTargets(): void
{
    $classes = ['fixed' => \stdClass::class];
    (new ClassInspector(objectOrClass: $classes[$_GET['class']] ?? \stdClass::class))->newInstance();
    (new ClassInspector(objectOrClass: new ExampleObject($_GET['argument'])))->newInstance();
    (new ClassInspector(objectOrClass: $_GET['class']))->newInstance();
    (new FunctionInspector(function: $_GET['function']))->invoke();
    (new MethodInspector(method: $_GET['method'], objectOrMethod: \stdClass::class))->invoke(null);
    (new MethodInspector(objectOrMethod: $_GET['class'], method: 'run'))->invoke(null);
    (new MethodInspector(objectOrMethod: new ($_GET['class'])($_GET['argument']), method: 'run'))->invoke(null);
    (new FunctionInspector(function: ['fixed' => \stdClass::class][$_GET['function']] ?? \stdClass::class))->invoke();
    (new MethodInspector(objectOrMethod: \stdClass::class, method: ['fixed' => \stdClass::class][$_GET['method']] ?? \stdClass::class))->invoke(null);
}
