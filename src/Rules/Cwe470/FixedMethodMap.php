<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\FixedMapVerifier;
use PhpParser\Node;
use PhpParser\Node\Expr;

final class FixedMethodMap
{
    public static function isFixedMap(Expr $expression): bool
    {
        if (!$expression instanceof Expr\Array_ || $expression->items === []) {
            return false;
        }
        foreach ($expression->items as $item) {
            if ($item->byRef || $item->unpack
                || ($item->key !== null && !$item->key instanceof Node\Scalar\String_ && !$item->key instanceof Node\Scalar\Int_)
                || !$item->value instanceof Node\Scalar\String_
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
            || !$expression->right instanceof Node\Scalar\String_
        ) {
            return null;
        }

        return $expression->left;
    }

    /** @param array<Node> $statements
     * @return list<int>
     */
    public static function verifiedLookups(array $statements): array
    {
        return FixedMapVerifier::verifiedLookups($statements, self::isFixedMap(...), self::lookup(...));
    }
}
