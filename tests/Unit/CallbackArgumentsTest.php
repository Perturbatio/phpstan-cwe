<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe470\CallbackArguments;
use PhpParser\Node;
use PhpParser\ParserFactory;

covers(CallbackArguments::class);

it('expands callback helper arguments with literal array semantics', function (string $code, ?array $expected): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php f(' . $code . ');')[0]->expr;
    $arguments = CallbackArguments::expand($call->getArgs());
    $actual = $arguments === null ? null : array_map(
        static fn (Node\Arg $argument): array => [$argument->name?->toString(), $argument->value instanceof Node\Scalar\String_ ? $argument->value->value : null],
        $arguments,
    );
    expect($actual)->toBe($expected);
})->with([
    'ordinary' => ['"first", value: "second"', [[null, 'first'], ['value', 'second']]],
    'numeric string keys' => ['...["1" => "first", "2" => "second"]', [[null, 'first'], [null, 'second']]],
    'non-numeric string key' => ['...["01" => "first"]', [['01', 'first']]],
    'zero numeric key' => ['...[0 => "first"]', [[null, 'first']]],
    'implicit duplicate zero' => ['...["first", 0 => "second"]', null],
    'implicit duplicate one' => ['...["first", "second", 1 => "third"]', null],
    'nested integer keys are reindexed' => ['...[2 => "first", ...[8 => "second"], "third"]', [[null, 'first'], [null, 'second'], [null, 'third']]],
    'nested named keys' => ['...[...["callback" => "first"]]', [['callback', 'first']]],
    'nested duplicate named key' => ['...["callback" => "first", ...["callback" => "second"]]', null],
    'duplicate after nested' => ['...[...["callback" => "first"], "callback" => "second"]', null],
    'unknown nested spread' => ['...[...$values]', null],
    'unknown array' => ['...$values', null],
    'reference' => ['...[&$value]', null],
    'dynamic key' => ['...[$key => "value"]', null],
    'duplicate numeric key' => ['...[0 => "first", "0" => "second"]', null],
    'negative numeric string' => ['...["-1" => "first"]', null],
    'maximum numeric string' => ['...["' . PHP_INT_MAX . '" => "first"]', null],
    'implicit key overflow' => ['...["' . (PHP_INT_MAX - 1) . '" => "first", "second"]', null],
    'nested key overflow' => ['...["' . (PHP_INT_MAX - 1) . '" => "first", ...["second"]]', null],
]);
