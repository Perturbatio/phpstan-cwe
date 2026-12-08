<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedClassMap;
use Perturbatio\PhpstanCwe\FixedMapVerifier;
use PhpParser\Node;
use PhpParser\ParserFactory;

covers(FixedClassMap::class, FixedMapVerifier::class);

it('accepts only literal maps of fixed class names', function (string $expression, bool $expected): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    expect(FixedClassMap::isFixedMap($nodes[0]->expr))->toBe($expected);
})->with([
    'class constants' => ["['a' => A::class, B::class]", true],
    'integer key' => ['[2 => A::class]', true],
    'empty' => ['[]', false],
    'non-array' => ['$map', false],
    'dynamic value' => ["['a' => \$_GET['class']]", false],
    'string value' => ["['a' => 'A']", false],
    'dynamic class' => ['[$class::class]', false],
    'late static class' => ['[static::class]', false],
    'self class' => ['[self::class]', false],
    'parent class' => ['[parent::class]', false],
    'upper static class' => ['[STATIC::class]', false],
    'upper class keyword' => ['[A::CLASS]', true],
    'other constant' => ['[A::OTHER]', false],
    'dynamic key' => ['[$key => A::class]', false],
    'reference' => ['[&$class]', false],
    'unpacked' => ['[...$values]', false],
]);

it('requires a fixed fallback and an array lookup', function (string $expression, bool $expected): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    expect(FixedClassMap::lookup($nodes[0]->expr) !== null)->toBe($expected);
})->with([
    'lookup' => ['$map[$key] ?? A::class', true],
    'no fallback' => ['$map[$key]', false],
    'dynamic fallback' => ['$map[$key] ?? $class', false],
    'not a lookup' => ['$map ?? A::class', false],
]);

it('proves only maps that cannot be changed or exposed', function (string $code, int $count): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code);
    expect(FixedClassMap::verifiedLookups($nodes))->toHaveCount($count);
})->with([
    'local map' => ['function f() { $map = [A::class]; $class = $map[$key] ?? A::class; }', 1],
    'top-level map' => ['$map = [A::class]; $class = $map[$key] ?? A::class;', 1],
    'namespace map' => ['namespace Example; $map = [A::class]; $class = $map[$key] ?? A::class;', 1],
    'replacement' => ['$map = [A::class]; $map = [B::class]; $class = $map[$key] ?? A::class;', 0],
    'write' => ['$map = [A::class]; $map[$key] = $_GET["class"]; $class = $map[$key] ?? A::class;', 0],
    'reference' => ['$map = [A::class]; $copy = &$map; $class = $map[$key] ?? A::class;', 0],
    'escape' => ['$map = [A::class]; change($map); $class = $map[$key] ?? A::class;', 0],
    'unset' => ['$map = [A::class]; unset($map); $class = $map[$key] ?? A::class;', 0],
    'conditional declaration' => ['if ($condition) { $map = [A::class]; } $class = $map[$key] ?? A::class;', 0],
    'declaration after lookup' => ['$class = $map[$key] ?? A::class; $map = [A::class];', 0],
    'dynamic variable' => ['$map = [A::class]; $$key = $_GET["class"]; $class = $map[$key] ?? A::class;', 0],
    'globals' => ['$map = [A::class]; $GLOBALS["map"] = []; $class = $map[$key] ?? A::class;', 0],
    'superglobal map' => ['$_GET = [A::class]; $class = $_GET[$key] ?? A::class;', 0],
    'extract' => ['$map = [A::class]; extract($values); $class = $map[$key] ?? A::class;', 0],
    'uppercase extract' => ['$map = [A::class]; EXTRACT($values); $class = $map[$key] ?? A::class;', 0],
    'eval' => ['$map = [A::class]; eval($code); $class = $map[$key] ?? A::class;', 0],
    'include' => ['$map = [A::class]; include $file; $class = $map[$key] ?? A::class;', 0],
    'dynamic key changes map' => ['$map = [A::class]; $class = $map[change($map)] ?? A::class;', 0],
    'expression lookup' => ['$map = [A::class]; $class = ($a . $b)[$key] ?? A::class;', 0],
    'empty destructuring slot' => ['$map = [A::class]; [$first, , $last] = $values; $class = $map[$key] ?? A::class;', 1],
    'superglobal post' => ['$_POST = [A::class]; $class = $_POST[$key] ?? A::class;', 0],
    'superglobal cookie' => ['$_COOKIE = [A::class]; $class = $_COOKIE[$key] ?? A::class;', 0],
    'superglobal request' => ['$_REQUEST = [A::class]; $class = $_REQUEST[$key] ?? A::class;', 0],
    'superglobal server' => ['$_SERVER = [A::class]; $class = $_SERVER[$key] ?? A::class;', 0],
    'superglobal env' => ['$_ENV = [A::class]; $class = $_ENV[$key] ?? A::class;', 0],
    'superglobal files' => ['$_FILES = [A::class]; $class = $_FILES[$key] ?? A::class;', 0],
    'superglobal session' => ['$_SESSION = [A::class]; $class = $_SESSION[$key] ?? A::class;', 0],
]);

it('rejects a lookup without an array key', function (): void {
    $expression = new Node\Expr\BinaryOp\Coalesce(
        new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('map')),
        new Node\Expr\ClassConstFetch(new Node\Name('A'), 'class'),
    );
    expect(FixedClassMap::lookup($expression))->toBeNull();
});

it('rejects references and dynamic class constant names in maps', function (): void {
    $class = new Node\Expr\ClassConstFetch(new Node\Name('A'), 'class');
    $reference = new Node\Expr\Array_([new Node\ArrayItem($class, byRef: true)]);
    $dynamicName = new Node\Expr\ClassConstFetch(new Node\Name('A'), new Node\Expr\Variable('name'));

    expect(FixedClassMap::isFixedMap($reference))->toBeFalse()
        ->and(FixedClassMap::isFixedClass($dynamicName))->toBeFalse();
});

it('requires the map assignment to end before the lookup', function (): void {
    $class = new Node\Expr\ClassConstFetch(new Node\Name('A'), 'class');
    $assignment = new Node\Stmt\Expression(new Node\Expr\Assign(
        new Node\Expr\Variable('map'),
        new Node\Expr\Array_([new Node\ArrayItem($class)]),
        ['endTokenPos' => 10],
    ));
    $lookup = new Node\Stmt\Expression(new Node\Expr\BinaryOp\Coalesce(
        new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('map'), new Node\Expr\Variable('key')),
        $class,
        ['startTokenPos' => 10],
    ));

    expect(FixedClassMap::verifiedLookups([$assignment, $lookup]))->toBe([]);
});
