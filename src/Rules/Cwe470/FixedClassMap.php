<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class FixedClassMap
{
    public static function isFixedClass(Expr $expression): bool
    {
        return $expression instanceof Expr\ClassConstFetch
            && $expression->class instanceof Node\Name
            && !in_array(strtolower($expression->class->toString()), ['self', 'parent', 'static'], true)
            && $expression->name instanceof Node\Identifier
            && strtolower($expression->name->toString()) === 'class';
    }

    public static function isFixedMap(Expr $expression): bool
    {
        if (!$expression instanceof Expr\Array_ || $expression->items === []) {
            return false;
        }
        foreach ($expression->items as $item) {
            if ($item->byRef || $item->unpack
                || ($item->key !== null && !$item->key instanceof Node\Scalar\String_ && !$item->key instanceof Node\Scalar\Int_)
                || !self::isFixedClass($item->value)
            ) {
                return false;
            }
        }

        return true;
    }

    public static function lookup(Expr $expression): ?Expr\ArrayDimFetch
    {
        if (!$expression instanceof Expr\BinaryOp\Coalesce
            || !$expression->left instanceof Expr\ArrayDimFetch
            || $expression->left->dim === null
            || !self::isFixedClass($expression->right)
        ) {
            return null;
        }

        return $expression->left;
    }

    /**
     * @param array<Node> $statements
     * @return list<int>
     */
    public static function verifiedLookups(array $statements): array
    {
        $definitions = [];
        $lookups = [];
        $invalid = [];
        $hasDynamicAccess = false;
        $visit = static function (Node $node, ?Node $parent) use (&$visit, &$definitions, &$lookups, &$invalid, &$hasDynamicAccess): void {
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
                && self::isFixedMap($node->expr->expr)
            ) {
                $definitions[$node->expr->var->name][] = $node->expr->getEndTokenPos();
                return;
            }
            if ($node instanceof Expr && ($lookup = self::lookup($node)) !== null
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
