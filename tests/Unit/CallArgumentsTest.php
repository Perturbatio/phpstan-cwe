<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\CallArguments;
use PhpParser\Node;
use PhpParser\ParserFactory;

covers(CallArguments::class);

it('binds argument arrays in iteration order', function (): void {
    $first = new Node\Scalar\String_('one');
    $second = new Node\Scalar\String_('two');
    expect(CallArguments::bindNames([3 => new Node\Arg($first), 8 => new Node\Arg($second)], ['first', 'second']))
        ->toBe(['first' => $first, 'second' => $second]);
});

it('expands only supported literal argument lists', function (string $code, ?array $expected): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php f(' . $code . ');')[0]->expr;
    $arguments = CallArguments::expandLiteralUnpacking($call->getArgs());
    $actual = $arguments === null ? null : array_map(
        static fn (Node\Arg $argument): array => [$argument->name?->toString(), $argument->value instanceof Node\Scalar\String_ ? $argument->value->value : null],
        $arguments,
    );
    expect($actual)->toBe($expected);
})->with([
    'ordinary' => ['"first", value: "second"', [[null, 'first'], ['value', 'second']]],
    'literal spread' => ['...["first", "value" => "second"]', [[null, 'first'], ['value', 'second']]],
    'empty spread' => ['...[]', []],
    'unknown spread' => ['...$values', null],
    'nested spread' => ['...[...$values]', null],
    'reference' => ['...[&$value]', null],
    'dynamic key' => ['...[$key => "value"]', null],
    'duplicate key' => ['...[0 => "first", 0 => "second"]', null],
    'negative key' => ['...[-1 => "value"]', null],
    'maximum key' => ['...[PHP_INT_MAX => "value"]', null],
]);

it('binds positional and named arguments without accepting invalid calls', function (string $code, ?array $expected): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php f(' . $code . ');')[0]->expr;
    $arguments = CallArguments::bindNames($call->getArgs(), ['first', 'second']);
    $actual = $arguments === null ? null : array_map(static fn (Node\Expr $value): string => $value->value, $arguments);
    expect($actual)->toBe($expected);
})->with([
    'empty' => ['', []],
    'positional' => ['"one", "two"', ['first' => 'one', 'second' => 'two']],
    'named' => ['second: "two", first: "one"', ['second' => 'two', 'first' => 'one']],
    'mixed' => ['"one", second: "two"', ['first' => 'one', 'second' => 'two']],
    'duplicate' => ['"one", first: "two"', null],
    'positional after named' => ['second: "two", "one"', null],
    'unknown name' => ['unknown: "one"', null],
    'too many' => ['"one", "two", "three"', null],
    'spread' => ['...["one"]', null],
]);
