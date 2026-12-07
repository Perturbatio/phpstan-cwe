<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class ClassInstantiationPattern
{
    public function target(Node $node): ?Expr
    {
        return $node instanceof Expr\New_ && $node->class instanceof Expr
            ? $node->class
            : null;
    }
}
