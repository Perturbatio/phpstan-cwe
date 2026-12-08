<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\FixedMapVerifier;
use PhpParser\Node;
use PhpParser\ParserFactory;

covers(FixedMapVerifier::class);

it('verifies maps with caller-selected values and fallbacks', function (string $code, int $count): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code);
    $isFixedMap = static fn (Node\Expr $node): bool => $node instanceof Node\Expr\Array_
        && count($node->items) === 1 && $node->items[0]->value instanceof Node\Scalar\Int_;
    $findLookup = static fn (Node\Expr $node): ?Node\Expr\ArrayDimFetch => $node instanceof Node\Expr\BinaryOp\Coalesce
        && $node->left instanceof Node\Expr\ArrayDimFetch && $node->right instanceof Node\Scalar\Int_ ? $node->left : null;
    expect(FixedMapVerifier::verifiedLookups($nodes, $isFixedMap, $findLookup))->toHaveCount($count);
})->with([
    'fixed' => ['$map = [1]; $value = $map[$key] ?? 2;', 1],
    'changed' => ['$map = [1]; $map[0] = 3; $value = $map[$key] ?? 2;', 0],
    'unsupported value' => ['$map = ["one"]; $value = $map[$key] ?? 2;', 0],
    'unsupported fallback' => ['$map = [1]; $value = $map[$key] ?? "two";', 0],
    'dynamic access' => ['$map = [1]; $$name = 3; $value = $map[$key] ?? 2;', 0],
]);
