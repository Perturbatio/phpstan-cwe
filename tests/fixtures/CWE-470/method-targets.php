<?php

namespace Cwe470MethodTargets;

use Illuminate\Http\Request;

function callTargets(object $controller, Request $request): void
{
    $method = $_GET['method'];
    $copy = $method;
    $controller->$copy(); // Report: Request input selects a method.
    $controller?->{$method}(); // Report: Request input selects a method.
    $controller->{$_POST['method']}(); // Report: Request input selects a method.
    $controller->fixed($_GET['argument']); // No report: Input is an argument.
    $controller->$copy(...); // No report: This creates a callable.
    $copy = 'fixed';
    $controller->$copy($_GET['argument']); // No report: The method is fixed.
    $controller->{$request->input('method')}(); // Report in Laravel: Input selects a method.
    $class = $_GET['class'];
    $class::run(); // Report: Input selects the class.
    $class::{$_POST['method']}(); // Report twice: Input selects the class and method.
    Fixed::{$method}(); // Report: Input selects a static method.
    Fixed::run($_GET['argument']); // No report: Input is an argument.
    $class::run(...); // No report: This creates a callable.
    $class = Fixed::class;
    $class::run(); // No report: The class is fixed.
    $classes = ['fixed' => Fixed::class];
    ($classes[$_GET['class']] ?? Fixed::class)::run(); // No report: The map selects a fixed class.
    $methods = ['run' => 'run'];
    $controller->{$methods[$_GET['method']] ?? 'run'}(); // No report: The method map is fixed.
    $closure = function () use ($controller, $method): void {
        $controller->$method(); // Report: The closure captures input.
    };
    $closure();
    invokeMethod($controller, $_POST['method']);
}

function invokeMethod(object $controller, string $method): void
{
    $controller->$method(); // Report: A call passes input.
}

class Fixed
{
    public static function run(mixed $value = null): void
    {
    }
}

function otherTargets(object $controller, Request $request): void
{
    $method = $_GET['method'];
    if (method_exists($controller, $method)) {
        $controller->$method(); // Report: The type check is not an allow-list.
    }
    $class = $request->input('class');
    $class::run(); // Report in Laravel: Input selects a class.
    Fixed::{$request->input('method')}(); // Report in Laravel: Input selects a method.
    $fixedMethod = 'run';
    $_GET['class']::$fixedMethod(); // Report: Input selects the class.
    Fixed::{['run' => Fixed::class][$_GET['method']] ?? Fixed::class}(); // Report: A class map does not prove a method is approved.
    invokeStatic($_POST['class'], $_POST['method']);
}

function invokeStatic(string $class, string $method): void
{
    $class::$method(); // Report twice: A call passes both targets.
}

function fixedClassAndMethod(): void
{
    $safeClasses = ['fixed' => Fixed::class];
    ($safeClasses[$_GET['class']] ?? Fixed::class)::{$_POST['method']}(); // Report: Only the method is unverified.
    $method = $_GET['method'];
    $class = Fixed::class;
    $class::$method($_GET['argument']); // Report: Only the method is controlled.
    $method = 'run';
    $_GET['class']::$method(); // Report: Only the class is controlled.
}
