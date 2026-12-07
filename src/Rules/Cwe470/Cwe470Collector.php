<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use Perturbatio\PhpstanCwe\RequestInput;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\ObjectType;

/**
 * @phpstan-type Cwe470Assignment array{kind: 'assignment', scope: string, offset: int, startOffset: int, variable: string, expression: string, request: bool, variables: list<string>, sourceScope?: string, callableOffset?: int, callableVariable?: string, fixedMapOffset?: int}
 * @phpstan-type Cwe470Sink array{kind: 'sink', scope: string, offset: int, startOffset: int, line: int, expression: string, request: bool, variables: list<string>, reportOffset?: int, reportScope?: string, fixedMapOffset?: int}
 * @phpstan-type Cwe470Scope array{kind: 'scope', scope: string, offset: int, endOffset: int, captures: list<string>, references?: list<string>, parameters?: list<array{name: string, supported: bool}>}
 * @phpstan-type Cwe470Call array{kind: 'call', scope: string, offset: int, arguments: list<array{variable: string, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int}>}
 * @phpstan-type Cwe470Function array{kind: 'function', scope: string, offset: int, parameters: list<array{name: string, supported: bool}>, fixedDispatch?: bool}
 * @phpstan-type Cwe470NamedCall array{kind: 'namedCall', scope: string, offset: int, target: string, fallback: string|null, arguments: list<array{name: string|null, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int}>|null, requireFixed?: bool}
 * @phpstan-type Cwe470VariableCall array{kind: 'variableCall', scope: string, offset: int, variable: string, arguments: list<array{name: string|null, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int}>|null}
 * @phpstan-type Cwe470FlowEvent Cwe470Assignment|Cwe470Sink
 * @phpstan-type Cwe470Event Cwe470FlowEvent|Cwe470Scope|Cwe470Call|Cwe470Function|Cwe470NamedCall|Cwe470VariableCall
 * @implements Collector<Node, Cwe470Event|null>
 */
final class Cwe470Collector implements Collector
{
    public function __construct(
        private readonly ReflectionProvider $reflectionProvider,
        private readonly ClassInstantiationPattern $classInstantiationPattern,
        private readonly bool $checkLaravelInput = false,
    ) {
    }

    public function getNodeType(): string
    {
        return Node::class;
    }

    /** @return Cwe470Event|null */
    public function processNode(Node $node, Scope $scope): ?array
    {
        $scopeName = $scope->getClassReflection()?->getName() . '::' . ($scope->getFunctionName() ?? 'file');
        if ($node instanceof Node\Stmt\Function_ || $node instanceof Node\Stmt\ClassMethod) {
            $class = $scope->getClassReflection();
            if ($node instanceof Node\Stmt\ClassMethod && ($class === null || $node->stmts === null)) {
                return null;
            }
            $parameters = [];
            foreach ($node->params as $parameter) {
                if (!$parameter->var instanceof Expr\Variable || !is_string($parameter->var->name)) {
                    return null;
                }
                $parameters[] = [
                    'name' => $parameter->var->name,
                    'supported' => !$parameter->byRef && !$parameter->variadic,
                ];
            }

            return [
                'kind' => 'function',
                'scope' => $node instanceof Node\Stmt\ClassMethod
                    ? $class->getName() . '::' . $node->name->toString()
                    : '::' . ($scope->getNamespace() === null ? '' : $scope->getNamespace() . '\\') . $node->name->toString(),
                'offset' => $node->getStartTokenPos(),
                'parameters' => $parameters,
                ...($node instanceof Node\Stmt\ClassMethod ? ['fixedDispatch' => $class->isFinal() || $node->isFinal() || $node->isPrivate()] : []),
            ];
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name && !$node->isFirstClassCallable()) {
            $resolved = $this->reflectionProvider->resolveFunctionName($node->name, $scope);
            $namespacedName = $node->name->getAttribute('namespacedName');
            $target = $namespacedName instanceof Node\Name ? $namespacedName->toString() : ($resolved ?? $node->name->toString());
            return [
                'kind' => 'namedCall',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'target' => '::' . $target,
                'fallback' => $resolved === null ? null : '::' . $resolved,
                'arguments' => $this->namedArguments($node, $scope),
            ];
        }
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall)
            && $node->name instanceof Node\Identifier && !$node->isFirstClassCallable()
        ) {
            if ($node instanceof Expr\StaticCall) {
                if (!$node->class instanceof Node\Name || strtolower($node->class->toString()) === 'static') {
                    return null;
                }
                $type = new ObjectType($scope->resolveName($node->class));
            } else {
                $type = $scope->getType($node->var);
            }
            $classes = $type->getObjectClassNames();
            if (count($classes) !== 1) {
                return null;
            }
            $method = $scope->getMethodReflection($type, $node->name->toString());

            return [
                'kind' => 'namedCall',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'target' => ($method?->getDeclaringClass()->getName() ?? $classes[0]) . '::' . ($method?->getName() ?? $node->name->toString()),
                'fallback' => null,
                'arguments' => $this->namedArguments($node, $scope),
                'requireFixed' => $node instanceof Expr\MethodCall || strtolower($node->class->toString()) === 'self',
            ];
        }
        if ($node instanceof Expr\FuncCall && ($node->name instanceof Expr\Closure || $node->name instanceof Expr\ArrowFunction)
            && !$node->isFirstClassCallable()
        ) {
            $arguments = $this->callArguments($node, $node->name, $scope);
            if ($node->name instanceof Expr\Closure && $node->getArgs() === []) {
                foreach ($node->name->uses as $use) {
                    if ($use->byRef && is_string($use->var->name)) {
                        $arguments[] = [
                            'variable' => $use->var->name,
                            'expression' => '$' . $use->var->name,
                            'request' => false,
                            'variables' => [$use->var->name],
                        ];
                    }
                }
            }

            return [
                'kind' => 'call',
                'scope' => $scopeName,
                'offset' => $node->name->getStartTokenPos(),
                'arguments' => $arguments,
            ];
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Expr\Variable
            && is_string($node->name->name) && !$node->isFirstClassCallable()
        ) {
            return [
                'kind' => 'variableCall',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'variable' => $node->name->name,
                'arguments' => $this->namedArguments($node, $scope),
            ];
        }
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            $captures = [];
            $references = [];
            $parameters = [];
            foreach ($node->params as $parameter) {
                if ($parameter->var instanceof Expr\Variable && is_string($parameter->var->name)) {
                    $parameters[] = ['name' => $parameter->var->name, 'supported' => !$parameter->byRef && !$parameter->variadic];
                }
            }
            if ($node instanceof Expr\Closure) {
                foreach ($node->uses as $use) {
                    if (is_string($use->var->name)) {
                        if ($use->byRef) {
                            $references[] = $use->var->name;
                        } else {
                            $captures[] = $use->var->name;
                        }
                    }
                }
            } else {
                $parameterNames = [];
                foreach ($node->params as $parameter) {
                    if ($parameter->var instanceof Expr\Variable && is_string($parameter->var->name)) {
                        $parameterNames[] = $parameter->var->name;
                    }
                }
                $captures = array_values(array_unique(array_diff($this->arrowVariables($node->expr), $parameterNames)));
            }

            return [
                'kind' => 'scope',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'endOffset' => $node->getEndTokenPos(),
                'captures' => $captures,
                ...($parameters === [] ? [] : ['parameters' => $parameters]),
                ...($references === [] ? [] : ['references' => $references]),
            ];
        }

        if (($node instanceof Expr\Assign || $node instanceof Expr\AssignOp\Concat)
            && $node->var instanceof Expr\Variable && is_string($node->var->name)
        ) {
            $facts = $this->expressionFacts($node->expr, $scope);
            if ($node instanceof Expr\AssignOp\Concat && !in_array($node->var->name, $facts['variables'], true)) {
                $facts['variables'][] = $node->var->name;
            }

            return [
                'kind' => 'assignment',
                'scope' => $scopeName,
                'offset' => $node->getEndTokenPos(),
                'startOffset' => $node->getStartTokenPos(),
                'variable' => $node->var->name,
                'expression' => ExpressionText::of($node),
                ...$facts,
                ...($node instanceof Expr\Assign && ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction)
                    ? ['callableOffset' => $node->expr->getStartTokenPos()] : []),
                ...($node instanceof Expr\Assign && $node->expr instanceof Expr\Variable && is_string($node->expr->name)
                    ? ['callableVariable' => $node->expr->name] : []),
            ];
        }

        $target = $this->classInstantiationPattern->target($node);
        if ($target === null) {
            return null;
        }

        return [
            'kind' => 'sink',
            'scope' => $scopeName,
            'offset' => $node->getStartTokenPos(),
            'startOffset' => $node->getStartTokenPos(),
            'line' => $node->getStartLine(),
            'expression' => ExpressionText::of($target),
            ...$this->expressionFacts($target, $scope),
        ];
    }

    /** @return list<array{variable: string, expression: string, request: bool, variables: list<string>}> */
    private function callArguments(Expr\FuncCall $call, Expr\Closure|Expr\ArrowFunction $closure, Scope $scope): array
    {
        $parameters = $closure->params;
        $result = [];
        $used = [];
        $arguments = $this->expandArguments($call);
        if ($arguments === null) {
            return [];
        }
        $seenNamedArgument = false;
        foreach ($arguments as $index => $argument) {
            if ($argument->name === null && $seenNamedArgument) {
                return [];
            }
            $parameter = $parameters[$index] ?? null;
            if ($argument->name !== null) {
                $seenNamedArgument = true;
                $parameter = null;
                foreach ($parameters as $candidate) {
                    if ($candidate->var instanceof Expr\Variable && $candidate->var->name === $argument->name->toString()) {
                        $parameter = $candidate;
                    }
                }
            }
            if ($parameter === null || $parameter->variadic || $parameter->byRef
                || !$parameter->var instanceof Expr\Variable || !is_string($parameter->var->name)
                || in_array($parameter->var->name, $used, true)
            ) {
                return [];
            }
            $used[] = $parameter->var->name;
            $result[] = [
                'variable' => $parameter->var->name,
                'expression' => ExpressionText::of($argument->value),
                ...$this->expressionFacts($argument->value, $scope),
            ];
        }

        return $result;
    }

    /** @return list<Node\Arg>|null */
    private function expandArguments(Expr\FuncCall|Expr\MethodCall|Expr\StaticCall $call): ?array
    {
        $arguments = [];
        foreach ($call->getArgs() as $argument) {
            if (!$argument->unpack) {
                $arguments[] = $argument;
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
                $arguments[] = new Node\Arg($item->value, name: is_string($key) ? new Node\Identifier($key) : null);
            }
        }

        return $arguments;
    }

    /** @return list<array{name: string|null, expression: string, request: bool, variables: list<string>}>|null */
    private function namedArguments(Expr\FuncCall|Expr\MethodCall|Expr\StaticCall $call, Scope $scope): ?array
    {
        $expanded = $this->expandArguments($call);
        if ($expanded === null) {
            return null;
        }
        $arguments = [];
        foreach ($expanded as $argument) {
            $arguments[] = [
                'name' => $argument->name?->toString(),
                'expression' => ExpressionText::of($argument->value),
                ...$this->expressionFacts($argument->value, $scope),
            ];
        }

        return $arguments;
    }

    /** @return list<string> */
    private function arrowVariables(Node $node): array
    {
        if ($node instanceof Node\FunctionLike) {
            return [];
        }
        if ($node instanceof Expr\Variable && is_string($node->name)) {
            return [$node->name];
        }
        $variables = [];
        foreach ($node->getSubNodeNames() as $name) {
            $children = $node->$name;
            foreach (is_array($children) ? $children : [$children] as $child) {
                if ($child instanceof Node) {
                    array_push($variables, ...$this->arrowVariables($child));
                }
            }
        }

        return $variables;
    }

    /** @return array{request: bool, variables: list<string>, fixedMapOffset?: int} */
    private function expressionFacts(Expr $expression, Scope $scope): array
    {
        $lookup = FixedClassMap::lookup($expression);
        if ($lookup !== null && FixedClassMap::isFixedMap($lookup->var)) {
            return ['request' => false, 'variables' => []];
        }
        $variables = [];
        $request = RequestInput::inClassName(
            $expression,
            $scope,
            $this->reflectionProvider,
            static function (string $variable) use (&$variables): bool {
                $variables[] = $variable;

                return false;
            },
            $this->checkLaravelInput,
        );

        return [
            'request' => $request,
            'variables' => array_values(array_unique($variables)),
            ...($lookup !== null && $lookup->var instanceof Expr\Variable && is_string($lookup->var->name)
                ? ['fixedMapOffset' => $expression->getStartTokenPos()] : []),
        ];
    }
}
