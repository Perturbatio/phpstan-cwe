<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;

final class ReflectionInvocationPattern
{
    /** @return array{class: string, targets: list<Expr>}|null */
    public static function constructorTargets(Expr $expression, Scope $scope): ?array
    {
        if (!$expression instanceof Expr\New_ || !$expression->class instanceof Node\Name) {
            return null;
        }
        $class = strtolower($scope->resolveName($expression->class));
        $names = match ($class) {
            'reflectionclass' => ['objectOrClass'],
            'reflectionfunction' => ['function'],
            'reflectionmethod' => ['objectOrMethod', 'method'],
            default => null,
        };
        if ($names === null) {
            return null;
        }
        $targets = [];
        $seen = [];
        foreach ($expression->getArgs() as $index => $argument) {
            if ($argument->unpack) {
                return null;
            }
            $name = $argument->name?->toString() ?? $names[$index] ?? null;
            if ($name === null || !in_array($name, $names, true) || in_array($name, $seen, true)) {
                return null;
            }
            $seen[] = $name;
            $value = $argument->value;
            if (($class === 'reflectionmethod' && $name === 'objectOrMethod' || $class === 'reflectionclass')
                && $value instanceof Expr\New_
            ) {
                if ($value->class instanceof Node\Name || $value->class instanceof Node\Stmt\Class_) {
                    continue;
                }
                $value = $value->class;
            }
            $targets[] = $value;
        }

        return ['class' => $class, 'targets' => $targets];
    }

    /** @return 'reflection-class'|'reflection-function'|'reflection-method'|null */
    public static function identify(Node $node, Scope $scope): ?string
    {
        if (!$node instanceof Expr\MethodCall || !$node->name instanceof Node\Identifier || $node->isFirstClassCallable()) {
            return null;
        }
        $type = $scope->getType($node->var);
        $classes = $type->getObjectClassNames();
        if (!$type->isObject()->yes() || count($classes) !== 1) {
            return null;
        }
        $method = strtolower($node->name->toString());
        return match (strtolower($classes[0])) {
            'reflectionclass' => in_array($method, ['newinstance', 'newinstanceargs', 'newinstancewithoutconstructor'], true) ? 'reflection-class' : null,
            'reflectionfunction' => in_array($method, ['invoke', 'invokeargs'], true) ? 'reflection-function' : null,
            'reflectionmethod' => in_array($method, ['invoke', 'invokeargs'], true) ? 'reflection-method' : null,
            default => null,
        };
    }
}
