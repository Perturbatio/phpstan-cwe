<?php

namespace Cwe470MethodMapsAndFlow;

use Illuminate\Http\Request;

final class Handler
{
    public function first(string $class): void
    {
        new $class(); // Report: A supported call passes request input.
    }

    public function second(string $class): void
    {
        new $class(); // Report: A supported call passes request input.
    }

    public static function staticFirst(string $class): void
    {
        new $class(); // Report: A supported call passes request input.
    }
}

class ExtensibleHandler
{
    public function run(string $class): void
    {
        new $class(); // No report: The method can be overridden.
    }
}

function exercise(Handler $handler, ExtensibleHandler $extensible, Request $request): void
{
    $methods = ['one' => 'first', 'two' => 'second'];
    $method = $methods[$_GET['action']] ?? 'first';
    $handler->$method($_POST['class']); // No report: The method map is fixed.
    $handler->{['one' => 'first'][$_GET['action']] ?? 'second'}('Fixed'); // No report: The method map is fixed.
    Handler::{['one' => 'staticFirst'][$_GET['action']] ?? 'staticFirst'}($request->input('class')); // No report: The method map is fixed.
    $unknown = $_GET['method'];
    $handler->$unknown('Fixed'); // Report: The method name is controlled.
    $unsafeMethods = ['one' => $_GET['method']];
    $handler->{$unsafeMethods[$_GET['action']] ?? 'first'}('Fixed'); // Report: A map value is controlled.
    $changedMethods = ['one' => 'first'];
    $changedMethods['two'] = $_POST['method'];
    $handler->{$changedMethods[$_GET['action']] ?? 'first'}('Fixed'); // Report: The map can change.
    $extensibleMethod = 'run';
    $extensible->$extensibleMethod($_GET['class']); // No report: Dispatch can be overridden.
    $handler->$method('Fixed'); // No report: The argument is fixed.
    $method(); // Report: A method map does not prove a function is approved.
    new $method(); // Report: A method map does not prove a class is approved.
}

function otherCases(Handler $handler): void
{
    $otherMethods = ['one' => 'first'];
    $method = $otherMethods[$_GET['action']] ?? 'second';
    passMethod($handler, $method);
    $copy = $method;
    $copy .= $_POST['suffix'];
    $handler->$copy('Fixed'); // Report: Input changes the fixed method name.
    $method = $_GET['method'];
    $handler->$method('Fixed'); // Report: The assignment replaces the fixed name.
    $method = 'first';
    $handler?->$method(...['class' => $_GET['class']]); // No report: Input is an argument.
    $staticClass = Handler::class;
    $staticMethod = 'staticFirst';
    $staticClass::$staticMethod(class: $_POST['class']); // No report: Input is an argument.
    passMethod($handler, ['first' => 'first'][$_GET['action']] ?? 'second'); // No report: The method map is fixed.
    (function (string $target) use ($handler): void {
        $handler->$target('Fixed'); // No report: A closure gets a fixed method name.
    })(['first' => 'first'][$_GET['action']] ?? 'second');
    passMethod($handler, $otherMethods[$_GET['action']] ?? 'second'); // No report: The method map is fixed.
    (function (string $target) use ($handler): void {
        $handler->$target('Fixed'); // No report: A closure gets a fixed method name.
    })($otherMethods[$_GET['action']] ?? 'second');
    $prefix = $_POST['prefix'];
    $prefix .= $otherMethods[$_GET['action']] ?? 'second';
    $handler->$prefix('Fixed'); // Report: Input remains in the method name.
    $knownClasses = ['handler' => Handler::class];
    $class = $_POST['class'];
    $class .= $knownClasses[$_GET['action']] ?? Handler::class;
    new $class(); // Report: Input remains in the class name.
    $unknownClass = 'ClassThatDoesNotExist';
    $unknownClass::run($_GET['class']); // No report: The method body is not known.
    $previous = $_GET['method'];
    $previous = $otherMethods[$_GET['action']] ?? 'second';
    $handler->$previous('Fixed'); // No report: The fixed map replaces the input.
}

function passMethod(Handler $handler, string $method): void
{
    $handler->$method('Fixed'); // No report: A supported call passes a fixed method name.
}
