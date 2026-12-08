<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;

final class CallbackHelperPattern
{
    /** @return array{helper: string, callback: Expr, arguments: list<Node\Arg>, targets: array<'callback'|'callback-class'|'callback-method', Expr>}|null */
    public static function identify(Expr\FuncCall $call, Scope $scope, ReflectionProvider $provider): ?array
    {
        if (!$call->name instanceof Node\Name || $call->isFirstClassCallable()) {
            return null;
        }
        $resolved = $provider->resolveFunctionName($call->name, $scope);
        if ($resolved === null || !in_array(strtolower($resolved), ['call_user_func', 'call_user_func_array', 'forward_static_call', 'forward_static_call_array'], true)) {
            return null;
        }
        $arguments = CallbackArguments::expand($call->getArgs());
        if ($arguments === null) {
            return null;
        }
        $callback = null;
        foreach ($arguments as $index => $argument) {
            if ($argument->name?->toString() === 'callback' || ($index === 0 && $argument->name === null)) {
                if ($callback !== null) {
                    return null;
                }
                $callback = $argument->value;
            }
        }
        if ($callback === null) {
            return null;
        }
        $targets = ['callback' => $callback];
        if ($callback instanceof Expr\Array_) {
            $values = self::callableValues($callback);
            if ($values !== null) {
                $targets = ['callback-class' => $values[0], 'callback-method' => $values[1]];
            }
        }

        return ['helper' => strtolower($resolved), 'callback' => $callback, 'arguments' => $arguments, 'targets' => $targets];
    }

    /** @return array{Expr, Expr}|null */
    private static function callableValues(Expr\Array_ $array): ?array
    {
        $values = [];
        $nextIndex = 0;
        foreach ($array->items as $item) {
            if ($item->byRef || $item->unpack) {
                return null;
            }
            if ($item->key === null) {
                $key = $nextIndex;
            } elseif ($item->key instanceof Node\Scalar\Int_) {
                $key = $item->key->value;
            } else {
                return null;
            }
            if (($key !== 0 && $key !== 1) || isset($values[$key])) {
                return null;
            }
            $values[$key] = $item->value;
            $nextIndex = max($nextIndex, $key + 1);
        }

        return isset($values[0], $values[1]) ? [$values[0], $values[1]] : null;
    }
}
