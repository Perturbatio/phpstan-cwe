<?php

namespace Cwe470CallableLimits;

class ExtensibleFactory
{
    public function create(string $class): void
    {
        new $class(); // No report: A subclass can replace the method.
    }

    final public function fixed(string $class): void
    {
        new $class(); // Report: The final method cannot be replaced.
    }
}

final class OtherFactory
{
    public function create(string $class): void
    {
        new $class(); // Report: A resolved dynamic call passes input.
    }
}

function run(ExtensibleFactory $factory, OtherFactory $other): void
{
    $factory->create($_GET['class']);
    $factory->fixed($_GET['class']);
    $other->create(\stdClass::class);
    $method = 'create';
    $other->$method($_GET['class']);
    $callable = $factory->fixed(...);

    $first = function (string $class): void {
        new $class(); // No report: The variable is replaced before the call.
    };
    $first = function (string $class): void {
        new $class(); // Report: The replacement gets request input.
    };
    $first($_GET['class']);
}
