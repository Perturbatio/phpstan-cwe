<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class CallArguments
{
    /**
     * Expand literal arrays only. Return null for an unsupported spread.
     *
     * @param array<Node\Arg> $arguments
     * @return list<Node\Arg>|null
     */
    public static function expandLiteralUnpacking(array $arguments): ?array
    {
        $expanded = [];
        foreach ($arguments as $argument) {
            if (!$argument->unpack) {
                $expanded[] = $argument;
                continue;
            }
            if (!$argument->value instanceof Expr\Array_) {
                return null;
            }
            $keys = [];
            $nextIndex = 0;
            foreach ($argument->value->items as $item) {
                if ($item->unpack || $item->byRef) {
                    return null;
                }
                if ($item->key === null) {
                    if ($nextIndex === PHP_INT_MAX) {
                        return null;
                    }
                    $key = $nextIndex++;
                } elseif ($item->key instanceof Node\Scalar\Int_) {
                    $key = $item->key->value;
                    if ($key < 0 || $key === PHP_INT_MAX) {
                        return null;
                    }
                    $nextIndex = max($nextIndex, $key + 1);
                } elseif ($item->key instanceof Node\Scalar\String_) {
                    $key = $item->key->value;
                } else {
                    return null;
                }
                if (in_array($key, $keys, true)) {
                    return null;
                }
                $keys[] = $key;
                $expanded[] = new Node\Arg($item->value, name: is_string($key) ? new Node\Identifier($key) : null);
            }
        }

        return $expanded;
    }

    /**
     * Bind arguments in source order. Return null for an unsupported call.
     *
     * @param array<Node\Arg> $arguments
     * @param list<string> $names
     * @return array<string, Expr>|null
     */
    public static function bindNames(array $arguments, array $names): ?array
    {
        $result = [];
        $named = false;
        $index = 0;
        foreach ($arguments as $argument) {
            if ($argument->unpack || ($named && $argument->name === null)) {
                return null;
            }
            $named = $named || $argument->name !== null;
            $name = $argument->name?->toString() ?? $names[$index] ?? null;
            if ($name === null || !in_array($name, $names, true) || isset($result[$name])) {
                return null;
            }
            $result[$name] = $argument->value;
            $index++;
        }

        return $result;
    }
}
