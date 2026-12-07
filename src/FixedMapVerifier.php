<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class FixedMapVerifier
{
    /**
     * Find lookups of local maps that are not changed or exposed in the file.
     * The callbacks select the accepted map values and lookup forms.
     * Dynamic variables, globals, extract, eval, and includes reject all maps.
     *
     * @param array<Node> $statements
     * @param callable(Expr): bool $isFixedMap
     * @param callable(Expr): ?Expr\ArrayDimFetch $findLookup
     * @return list<int>
     */
    public static function verifiedLookups(array $statements, callable $isFixedMap, callable $findLookup): array
    {
        $definitions = [];
        $lookups = [];
        $invalid = [];
        $hasDynamicAccess = false;
        $visit = static function (Node $node, ?Node $parent) use (&$visit, &$definitions, &$lookups, &$invalid, &$hasDynamicAccess, $isFixedMap, $findLookup): void {
            if ($node instanceof Expr\Variable && !is_string($node->name)) {
                $hasDynamicAccess = true;
            }
            if ($node instanceof Expr\Variable && $node->name === 'GLOBALS') {
                $hasDynamicAccess = true;
            }
            if ($node instanceof Expr\Eval_ || $node instanceof Expr\Include_
                || ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name && strtolower($node->name->getLast()) === 'extract')
            ) {
                $hasDynamicAccess = true;
            }
            if ($node instanceof Node\Stmt\Expression
                && ($parent === null || $parent instanceof Node\Stmt\Namespace_ || $parent instanceof Node\FunctionLike)
                && $node->expr instanceof Expr\Assign
                && $node->expr->var instanceof Expr\Variable && is_string($node->expr->var->name)
                && !in_array($node->expr->var->name, ['_GET', '_POST', '_COOKIE', '_REQUEST', '_SERVER', '_ENV', '_FILES', '_SESSION'], true)
                && $isFixedMap($node->expr->expr)
            ) {
                $definitions[$node->expr->var->name][] = $node->expr->getEndTokenPos();
                return;
            }
            if ($node instanceof Expr && ($lookup = $findLookup($node)) !== null
                && $lookup->var instanceof Expr\Variable && is_string($lookup->var->name)
            ) {
                $lookups[] = [$node->getStartTokenPos(), $lookup->var->name];
                if ($lookup->dim !== null) {
                    $visit($lookup->dim, $node);
                }
                return;
            }
            if ($node instanceof Expr\Variable && is_string($node->name)) {
                $invalid[$node->name] = true;
            }
            foreach ($node->getSubNodeNames() as $name) {
                $child = $node->$name;
                if ($child instanceof Node) {
                    $visit($child, $node);
                } elseif (is_array($child)) {
                    foreach ($child as $item) {
                        if ($item instanceof Node) {
                            $visit($item, $node);
                        }
                    }
                }
            }
        };
        foreach ($statements as $statement) {
            $visit($statement, null);
        }
        if ($hasDynamicAccess) {
            return [];
        }
        $verified = [];
        foreach ($lookups as [$offset, $name]) {
            if (!($invalid[$name] ?? false) && count($definitions[$name] ?? []) === 1 && $definitions[$name][0] < $offset) {
                $verified[] = $offset;
            }
        }

        return $verified;
    }
}
