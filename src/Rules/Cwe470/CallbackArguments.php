<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;

final class CallbackArguments
{
    /** @param array<Node\Arg> $arguments
     * @return list<Node\Arg>|null
     */
    public static function expand(array $arguments): ?array
    {
        $result = [];
        foreach ($arguments as $argument) {
            if (!$argument->unpack) {
                $result[] = $argument;
                continue;
            }
            if (!$argument->value instanceof Expr\Array_ || ($values = self::arrayValues($argument->value)) === null) {
                return null;
            }
            foreach ($values as $key => $value) {
                $result[] = new Node\Arg($value, name: is_string($key) ? new Node\Identifier($key) : null);
            }
        }

        return $result;
    }

    /** @return array<int|string, Expr>|null */
    private static function arrayValues(Expr\Array_ $array): ?array
    {
        $values = [];
        $nextIndex = 0;
        foreach ($array->items as $item) {
            if ($item->byRef) {
                return null;
            }
            if ($item->unpack) {
                if (!$item->value instanceof Expr\Array_ || ($nested = self::arrayValues($item->value)) === null) {
                    return null;
                }
                foreach ($nested as $key => $value) {
                    if (is_int($key)) {
                        if ($nextIndex === PHP_INT_MAX) {
                            return null;
                        }
                        $values[$nextIndex++] = $value;
                    } elseif (isset($values[$key])) {
                        return null;
                    } else {
                        $values[$key] = $value;
                    }
                }
                continue;
            }
            if ($item->key === null) {
                if ($nextIndex === PHP_INT_MAX) {
                    return null;
                }
                $key = $nextIndex++;
            } elseif ($item->key instanceof Node\Scalar\Int_ || $item->key instanceof Node\Scalar\String_) {
                $key = array_keys([$item->key->value => $item->value])[0];
                if (is_int($key)) {
                    if ($key < 0 || $key === PHP_INT_MAX) {
                        return null;
                    }
                    $nextIndex = max($nextIndex, $key + 1);
                }
            } else {
                return null;
            }
            if (isset($values[$key])) {
                return null;
            }
            $values[$key] = $item->value;
        }

        return $values;
    }
}
