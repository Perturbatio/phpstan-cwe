<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedMethodMap;
use Perturbatio\PhpstanCwe\FixedMapVerifier;
use PhpParser\ParserFactory;

covers(FixedMethodMap::class, FixedMapVerifier::class);

it('verifies only unchanged local method maps', function (string $code, int $count): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code);
    expect(FixedMethodMap::verifiedLookups($nodes))->toHaveCount($count);
})->with([
    'local map' => ['function f() { $map = ["first", "second"]; $method = $map[$key] ?? "first"; }', 1],
    'multiple lookups' => ['$map = ["first"]; $a = $map[$key] ?? "first"; $b = $map[$key] ?? "second";', 2],
    'changed value' => ['$map = ["first"]; $map[0] = $_GET["method"]; $method = $map[$key] ?? "first";', 0],
    'reference' => ['$map = ["first"]; $copy = &$map; $method = $map[$key] ?? "first";', 0],
    'escaped map' => ['$map = ["first"]; change($map); $method = $map[$key] ?? "first";', 0],
    'conditional map' => ['if ($condition) { $map = ["first"]; } $method = $map[$key] ?? "first";', 0],
    'late map' => ['$method = $map[$key] ?? "first"; $map = ["first"];', 0],
    'dynamic map value' => ['$map = [$_GET["method"]]; $method = $map[$key] ?? "first";', 0],
    'dynamic fallback' => ['$map = ["first"]; $method = $map[$key] ?? $_GET["method"];', 0],
    'dynamic access' => ['$map = ["first"]; $$key = "other"; $method = $map[$key] ?? "first";', 0],
    'shared name' => ['function f() { $map = ["first"]; $method = $map[$key] ?? "first"; } function g() { $map = ["second"]; }', 0],
]);
