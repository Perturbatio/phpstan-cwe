<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class VariableFunctionCallPattern
{
    public static function target(Node $node): ?Expr
    {
        return $node instanceof Expr\FuncCall
            && $node->name instanceof Expr
            && !$node->name instanceof Expr\Closure
            && !$node->name instanceof Expr\ArrowFunction
            && !$node->isFirstClassCallable()
                ? $node->name
                : null;
    }
}
