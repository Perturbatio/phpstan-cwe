<?php

namespace Cwe470CallableFlow;

use Illuminate\Http\Request;

final class Factory
{
    public function create(string $class): void
    {
        new $class(); // Report: A method call passes request input.
    }

    public static function createStatic(string $class): void
    {
        new $class(); // Report: A static method call passes request input.
    }

    public function fixed(string $class): void
    {
        $class = \stdClass::class;
        new $class(); // No report: The parameter is replaced.
    }

    public function laravel(string $class): void
    {
        new $class(); // Report in Laravel: A method call passes request input.
    }
}

function run(Request $request): void
{
    $factory = new Factory();
    $class = $_GET['class'];
    $factory->create($class);
    $factory->create(\stdClass::class);
    Factory::createStatic(...['class' => $_POST['class']]);
    $factory->fixed($class);
    $factory->laravel(class: $request->input('class'));

    $callback = function (string $class): void {
        new $class(); // Report: A closure call passes request input.
    };
    $callback(\stdClass::class);
    $callback($_GET['class']);

    $alias = $callback;
    $callback = null;
    $alias(...['class' => $_POST['class']]);

    $safe = fn (string $class) => new $class(); // No report: The closure gets a fixed value.
    $safe(\stdClass::class);

    $laravel = fn (string $class) => new $class(); // Report in Laravel: The closure gets request input.
    $laravel($request->input('class'));
}
