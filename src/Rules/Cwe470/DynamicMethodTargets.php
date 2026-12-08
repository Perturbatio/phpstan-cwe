<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;

final class DynamicMethodTargets
{
    /** @return list<array{target: string, requireFixed: bool}> */
    public static function resolve(Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall $call, Scope $scope): array
    {
        if ($call->name instanceof Node\Identifier) {
            $methods = [$call->name->toString()];
        } else {
            $methods = self::constantStrings($scope->getType($call->name));
        }
        if ($methods === []) {
            return [];
        }

        if ($call instanceof Expr\StaticCall) {
            if ($call->class instanceof Node\Name) {
                if (strtolower($call->class->toString()) === 'static') {
                    return [];
                }
                $classes = [$scope->resolveName($call->class)];
                $requireFixed = strtolower($call->class->toString()) === 'self';
            } else {
                $classes = self::constantStrings($scope->getType($call->class));
                $requireFixed = false;
            }
            if (count($classes) !== 1) {
                return [];
            }
            $type = new ObjectType($classes[0]);
        } else {
            $type = $scope->getType($call->var);
            $classes = $type->getObjectClassNames();
            if (count($classes) !== 1) {
                return [];
            }
            $requireFixed = true;
        }
        $targets = [];
        foreach ($methods as $methodName) {
            $method = $scope->getMethodReflection($type, $methodName);
            $targets[] = [
                'target' => ($method?->getDeclaringClass()->getName() ?? $classes[0]) . '::' . ($method?->getName() ?? $methodName),
                'requireFixed' => $requireFixed,
            ];
        }

        return $targets;
    }

    /** @return list<string> */
    private static function constantStrings(Type $type): array
    {
        if (!$type->isConstantValue()->yes() || !$type->isString()->yes()) {
            return [];
        }
        $strings = $type->getConstantStrings();
        if (count($strings) > 16) {
            return [];
        }

        return array_map(static fn ($string): string => $string->getValue(), $strings);
    }
}
