<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\CallArguments;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;

final class ClassLookupPattern
{
    /** @return array{target: Expr, pattern: 'reflection-lookup'|'autoload'}|null */
    public static function identify(Node $node, Scope $scope, ReflectionProvider $provider): ?array
    {
        if ($node instanceof Expr\New_ && $node->class instanceof Node\Name) {
            $class = strtolower($scope->resolveName($node->class));
            $names = match ($class) {
                'reflectionclass' => ['objectOrClass'],
                'reflectionmethod' => ['objectOrMethod', 'method'],
                'reflectionproperty' => ['class', 'property'],
                'reflectionparameter' => ['function', 'param'],
                default => null,
            };
            if ($names === null) {
                return null;
            }
            $arguments = CallArguments::bindNames($node->getArgs(), $names);
            $target = $arguments[$names[0]] ?? null;
            if ($class === 'reflectionparameter') {
                $target = $target instanceof Expr\Array_ ? self::callableClass($target) : null;
            }
            if ($target instanceof Expr\New_) {
                $target = $target->class instanceof Expr ? $target->class : null;
            }

            return $target === null ? null : ['target' => $target, 'pattern' => 'reflection-lookup'];
        }
        if (!$node instanceof Expr\FuncCall || !$node->name instanceof Node\Name || $node->isFirstClassCallable()) {
            return null;
        }
        $resolved = $provider->resolveFunctionName($node->name, $scope);
        if ($resolved === null) {
            return null;
        }
        $configuration = match (strtolower($resolved)) {
            'class_exists' => [['class', 'autoload'], 'autoload', true],
            'interface_exists' => [['interface', 'autoload'], 'autoload', true],
            'trait_exists' => [['trait', 'autoload'], 'autoload', true],
            'enum_exists' => [['enum', 'autoload'], 'autoload', true],
            'is_a' => [['object_or_class', 'class', 'allow_string'], 'allow_string', false],
            'is_subclass_of' => [['object_or_class', 'class', 'allow_string'], 'allow_string', true],
            default => null,
        };
        if ($configuration === null) {
            return null;
        }
        [$names, $option, $default] = $configuration;
        $arguments = CallArguments::bindNames($node->getArgs(), $names);
        $target = $arguments[$names[0]] ?? null;
        if ($target === null || (isset($arguments[$option])
            ? $scope->getType($arguments[$option])->toBoolean()->isFalse()->yes()
            : !$default)
        ) {
            return null;
        }
        if ($target instanceof Expr\New_) {
            $target = $target->class instanceof Expr ? $target->class : null;
        }

        return $target === null ? null : ['target' => $target, 'pattern' => 'autoload'];
    }

    private static function callableClass(Expr\Array_ $array): ?Expr
    {
        $values = [];
        $nextIndex = 0;
        foreach ($array->items as $item) {
            if ($item->unpack || $item->byRef) {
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

        return isset($values[0], $values[1]) ? $values[0] : null;
    }

}
