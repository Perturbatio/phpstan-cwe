<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use PhpParser\Node;
use PhpParser\Node\Expr;

final class DynamicMethodCallPattern
{
    public static function identity(Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall $node): string
    {
        $call = clone $node;
        $call->args = [];

        return ExpressionText::of($call);
    }

    /** @return array{call: Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall, targets: array<'object-method'|'static-method'|'static-class', Expr>}|null */
    public static function identify(Node $node): ?array
    {
        if ($node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            return !$node->isFirstClassCallable() && $node->name instanceof Expr
                ? ['call' => $node, 'targets' => ['object-method' => $node->name]]
                : null;
        }
        if (!$node instanceof Expr\StaticCall || $node->isFirstClassCallable()) {
            return null;
        }
        $targets = [];
        if ($node->class instanceof Expr) {
            $targets['static-class'] = $node->class;
        }
        if ($node->name instanceof Expr) {
            $targets['static-method'] = $node->name;
        }

        return $targets === [] ? null : ['call' => $node, 'targets' => $targets];
    }
}
