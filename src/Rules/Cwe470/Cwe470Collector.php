<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\CallArguments;
use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use Perturbatio\PhpstanCwe\RequestInput;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\ObjectType;

/**
 * @phpstan-type Cwe470Assignment array{kind: 'assignment', scope: string, offset: int, startOffset: int, variable: string, expression: string, request: bool, variables: list<string>, sourceScope?: string, callableOffset?: int, callableVariable?: string, fixedMapOffset?: int, fixedMapPrevious?: string, methodMapOffset?: int, methodMapSafe?: bool, methodMapPrevious?: string}
 * @phpstan-type Cwe470Sink array{kind: 'sink', scope: string, offset: int, startOffset: int, line: int, expression: string, request: bool, variables: list<string>, reportOffset?: int, reportScope?: string, fixedMapOffset?: int, methodMapOffset?: int, methodMapSafe?: bool, targetIdentity?: string, pattern?: 'function'|'reflection-class'|'reflection-function'|'reflection-method'|'reflection-lookup'|'autoload'|'object-method'|'static-method'|'static-class'|'callback'|'callback-class'|'callback-method'|'callback-uncertain'}
 * @phpstan-type Cwe470SinkGroup array{kind: 'sinks', sinks: list<Cwe470Sink>, calls?: list<Cwe470NamedCall>, callbackCalls?: list<Cwe470NamedCall|Cwe470VariableCall>, shadow?: string}
 * @phpstan-type Cwe470Scope array{kind: 'scope', scope: string, offset: int, endOffset: int, captures: list<string>, references?: list<string>, parameters?: list<array{name: string, supported: bool}>}
 * @phpstan-type Cwe470Call array{kind: 'call', scope: string, offset: int, arguments: list<array{variable: string, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int, methodMapOffset?: int, methodMapSafe?: bool}>}
 * @phpstan-type Cwe470Function array{kind: 'function', scope: string, offset: int, parameters: list<array{name: string, supported: bool}>, fixedDispatch?: bool}
 * @phpstan-type Cwe470NamedCall array{kind: 'namedCall', scope: string, offset: int, target: string, fallback: string|null, arguments: list<array{name: string|null, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int, methodMapOffset?: int, methodMapSafe?: bool}>|null, requireFixed?: bool, targetSink?: Cwe470Sink}
 * @phpstan-type Cwe470VariableCall array{kind: 'variableCall', scope: string, offset: int, variable: string, arguments: list<array{name: string|null, expression: string, request: bool, variables: list<string>, fixedMapOffset?: int, methodMapOffset?: int, methodMapSafe?: bool}>|null, targetSink?: Cwe470Sink}
 * @phpstan-type Cwe470FlowEvent Cwe470Assignment|Cwe470Sink
 * @phpstan-type Cwe470Event Cwe470FlowEvent|Cwe470Scope|Cwe470Call|Cwe470Function|Cwe470NamedCall|Cwe470VariableCall
 * @phpstan-type Cwe470CollectedEvent Cwe470Event|Cwe470SinkGroup
 * @implements Collector<Node, Cwe470CollectedEvent|null>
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

    /** @return Cwe470CollectedEvent|null */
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
            $lookup = ClassLookupPattern::identify($node, $scope, $this->reflectionProvider);
            $call = [
                'kind' => 'namedCall',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'target' => '::' . $target,
                'fallback' => $resolved === null ? null : '::' . $resolved,
                'arguments' => $this->namedArguments($node, $scope),
                ...($lookup === null ? [] : ['targetSink' => $this->lookupSink($node, $lookup, $scopeName, $scope)]),
            ];
            $callback = CallbackHelperPattern::identify($node, $scope, $this->reflectionProvider);
            if ($callback === null) {
                $arguments = $node->getArgs();
                $target = $arguments[0]->value ?? null;
                if ($resolved !== null
                    && in_array(strtolower($resolved), ['call_user_func', 'call_user_func_array', 'forward_static_call', 'forward_static_call_array'], true)
                    && count($arguments) === 1 && $arguments[0]->unpack
                    && $target instanceof Expr\Variable && is_string($target->name)
                ) {
                    return [
                        'kind' => 'sinks',
                        'sinks' => [[
                            'kind' => 'sink', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
                            'startOffset' => $node->getStartTokenPos(), 'line' => $node->getStartLine(),
                            'expression' => ExpressionText::of($target),
                            'request' => false, 'variables' => [$target->name],
                            'pattern' => 'callback-uncertain', 'targetIdentity' => strtolower($resolved),
                        ]],
                        'calls' => [$call],
                        ...($node->name->isUnqualified() && $scope->getNamespace() !== null
                            ? ['shadow' => '::' . $scope->getNamespace() . '\\' . $node->name->toString()] : []),
                    ];
                }
                return $call;
            }
            $sinks = [];
            foreach ($callback['targets'] as $pattern => $callbackTarget) {
                $sinks[] = [
                    'kind' => 'sink', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
                    'startOffset' => $node->getStartTokenPos(), 'line' => $node->getStartLine(),
                    'expression' => ExpressionText::of($callbackTarget),
                    ...$this->expressionFacts($callbackTarget, $scope, $pattern === 'callback-class'),
                    'pattern' => $pattern, 'targetIdentity' => $callback['helper'],
                ];
            }

            $callbackCalls = $this->callbackCalls($node, $callback, $scopeName, $scope);
            return [
                'kind' => 'sinks', 'sinks' => $sinks, 'calls' => [$call],
                ...($callbackCalls === [] ? [] : ['callbackCalls' => $callbackCalls]),
                ...($node->name->isUnqualified() && $scope->getNamespace() !== null
                    ? ['shadow' => '::' . $scope->getNamespace() . '\\' . $node->name->toString()] : []),
            ];
        }
        if (($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall)
            && $node->name instanceof Node\Identifier && !$node->isFirstClassCallable()
            && ($node instanceof Expr\MethodCall || $node->class instanceof Node\Name)
        ) {
            $targetSink = [];
            if ($node instanceof Expr\StaticCall) {
                if (strtolower($node->class->toString()) === 'static') {
                    return null;
                }
                $type = new ObjectType($scope->resolveName($node->class));
            } else {
                $type = $scope->getType($node->var);
                $reflectionPattern = ReflectionInvocationPattern::identify($node, $scope);
                if ($reflectionPattern !== null) {
                    $targetSink = ['targetSink' => [
                        'kind' => 'sink', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
                        'startOffset' => $node->getStartTokenPos(), 'line' => $node->getStartLine(),
                        'expression' => ExpressionText::of($node->var), ...$this->expressionFacts($node->var, $scope),
                        'pattern' => $reflectionPattern,
                    ]];
                }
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
                ...$targetSink,
            ];
        }
        $methodCall = DynamicMethodCallPattern::identify($node);
        if ($methodCall !== null) {
            $sinks = [];
            foreach ($methodCall['targets'] as $pattern => $target) {
                $sinks[] = [
                    'kind' => 'sink', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
                    'startOffset' => $node->getStartTokenPos(), 'line' => $node->getStartLine(),
                    'expression' => ExpressionText::of($target),
                    ...$this->expressionFacts($target, $scope, $pattern === 'static-class'),
                    'pattern' => $pattern, 'targetIdentity' => DynamicMethodCallPattern::identity($methodCall['call']),
                ];
            }

            $calls = [];
            foreach (DynamicMethodTargets::resolve($methodCall['call'], $scope) as $target) {
                $calls[] = [
                    'kind' => 'namedCall', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
                    'target' => $target['target'], 'fallback' => null,
                    'arguments' => $this->namedArguments($methodCall['call'], $scope),
                    'requireFixed' => $target['requireFixed'],
                ];
            }

            return ['kind' => 'sinks', 'sinks' => $sinks, ...($calls === [] ? [] : ['calls' => $calls])];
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
                'targetSink' => [
                    'kind' => 'sink', 'scope' => $scopeName,
                    'offset' => $node->getStartTokenPos(), 'startOffset' => $node->getStartTokenPos(),
                    'line' => $node->getStartLine(), 'expression' => ExpressionText::of($node->name),
                    'request' => false, 'variables' => [$node->name->name], 'pattern' => 'function',
                ],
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
                ...($node instanceof Expr\AssignOp\Concat && isset($facts['fixedMapOffset'])
                    ? ['fixedMapPrevious' => $node->var->name] : []),
                ...($node instanceof Expr\AssignOp\Concat && (isset($facts['methodMapOffset']) || isset($facts['methodMapSafe']))
                    ? ['methodMapPrevious' => $node->var->name] : []),
                ...($node instanceof Expr\Assign && ($node->expr instanceof Expr\Closure || $node->expr instanceof Expr\ArrowFunction)
                    ? ['callableOffset' => $node->expr->getStartTokenPos()] : []),
                ...($node instanceof Expr\Assign && $node->expr instanceof Expr\Variable && is_string($node->expr->name)
                    ? ['callableVariable' => $node->expr->name] : []),
            ];
        }

        $lookup = ClassLookupPattern::identify($node, $scope, $this->reflectionProvider);
        if ($lookup !== null) {
            return $this->lookupSink($node, $lookup, $scopeName, $scope);
        }
        $functionTarget = VariableFunctionCallPattern::target($node);
        $target = $functionTarget ?? $this->classInstantiationPattern->target($node);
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
            ...($functionTarget !== null ? ['pattern' => 'function'] : []),
        ];
    }

    /** @param array{target: Expr, pattern: 'reflection-lookup'|'autoload'} $lookup
     * @return Cwe470Sink
     */
    private function lookupSink(Node $node, array $lookup, string $scopeName, Scope $scope): array
    {
        return [
            'kind' => 'sink', 'scope' => $scopeName, 'offset' => $node->getStartTokenPos(),
            'startOffset' => $node->getStartTokenPos(), 'line' => $node->getStartLine(),
            'expression' => ExpressionText::of($lookup['target']),
            ...$this->expressionFacts($lookup['target'], $scope), 'pattern' => $lookup['pattern'],
        ];
    }

    /** @return list<array{variable: string, expression: string, request: bool, variables: list<string>}> */
    private function callArguments(Expr\FuncCall $call, Expr\Closure|Expr\ArrowFunction $closure, Scope $scope): array
    {
        $parameters = $closure->params;
        $result = [];
        $used = [];
        $arguments = CallArguments::expandLiteralUnpacking($call->getArgs());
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

    /** @return list<array{name: string|null, expression: string, request: bool, variables: list<string>}>|null */
    private function namedArguments(Expr\FuncCall|Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall $call, Scope $scope): ?array
    {
        $expanded = CallArguments::expandLiteralUnpacking($call->getArgs());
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

    /** @param array{helper: string, callback: Expr, arguments: list<Node\Arg>, targets: array<'callback'|'callback-class'|'callback-method', Expr>} $callback
     * @return list<Cwe470NamedCall|Cwe470VariableCall>
     */
    private function callbackCalls(Expr\FuncCall $call, array $callback, string $scopeName, Scope $scope): array
    {
        $forwarded = [];
        foreach ($callback['arguments'] as $argument) {
            if ($argument->value !== $callback['callback']) {
                $forwarded[] = $argument;
            }
        }
        if (str_ends_with($callback['helper'], '_array')) {
            if (count($forwarded) !== 1 || !($forwarded[0]->name === null || $forwarded[0]->name->toString() === 'args')) {
                return [];
            }
            $forwarded = CallbackArguments::expand([new Node\Arg($forwarded[0]->value, unpack: true)]);
            if ($forwarded === null) {
                return [];
            }
        }
        $facts = [];
        foreach ($forwarded as $argument) {
            $facts[] = [
                'name' => $argument->name?->toString(),
                'expression' => ExpressionText::of($argument->value),
                ...$this->expressionFacts($argument->value, $scope),
            ];
        }
        $target = $callback['callback'];
        if (isset($callback['targets']['callback-class'], $callback['targets']['callback-method'])) {
            $class = $callback['targets']['callback-class'];
            $method = $callback['targets']['callback-method'];
            if ($class instanceof Expr\ClassConstFetch && $class->class instanceof Node\Name
                && $class->name instanceof Node\Identifier && strtolower($class->name->toString()) === 'class'
            ) {
                $methodCall = new Expr\StaticCall($class->class, $method);
            } elseif ($class instanceof Node\Scalar\String_) {
                $methodCall = new Expr\StaticCall(new Node\Name\FullyQualified(ltrim($class->value, '\\')), $method);
            } else {
                $methodCall = new Expr\MethodCall($class, $method);
            }
            $calls = [];
            foreach (DynamicMethodTargets::resolve($methodCall, $scope) as $resolved) {
                $calls[] = [
                    'kind' => 'namedCall', 'scope' => $scopeName, 'offset' => $call->getStartTokenPos(),
                    'target' => $resolved['target'], 'fallback' => null, 'arguments' => $facts,
                    'requireFixed' => $resolved['requireFixed'],
                ];
            }

            return $calls;
        }
        if ($target instanceof Expr\Variable && is_string($target->name)) {
            return [[
                'kind' => 'variableCall', 'scope' => $scopeName, 'offset' => $call->getStartTokenPos(),
                'variable' => $target->name, 'arguments' => $facts,
            ]];
        }
        $type = $scope->getType($target);
        $names = $type->getConstantStrings();
        if (count($names) !== 1 || !$type->isString()->yes() || !$type->isConstantValue()->yes()) {
            return [];
        }
        return [[
            'kind' => 'namedCall', 'scope' => $scopeName, 'offset' => $call->getStartTokenPos(),
            'target' => '::' . ltrim($names[0]->getValue(), '\\'), 'fallback' => null, 'arguments' => $facts,
        ]];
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

    /** @return array{request: bool, variables: list<string>, fixedMapOffset?: int, methodMapOffset?: int, methodMapSafe?: bool} */
    private function expressionFacts(Expr $expression, Scope $scope, bool $allowFixedClassMap = true): array
    {
        $reflectionTargets = ReflectionInvocationPattern::constructorTargets($expression, $scope);
        if ($reflectionTargets !== null) {
            if ($reflectionTargets['class'] === 'reflectionclass' && count($reflectionTargets['targets']) === 1) {
                return $this->expressionFacts($reflectionTargets['targets'][0], $scope);
            }
            $request = false;
            $variables = [];
            foreach ($reflectionTargets['targets'] as $target) {
                $facts = $this->expressionFacts($target, $scope, false);
                $request = $request || $facts['request'];
                array_push($variables, ...$facts['variables']);
            }

            return ['request' => $request, 'variables' => array_values(array_unique($variables))];
        }
        $lookup = $allowFixedClassMap ? FixedClassMap::lookup($expression) : null;
        if ($lookup !== null && FixedClassMap::isFixedMap($lookup->var)) {
            return ['request' => false, 'variables' => []];
        }
        $variables = [];
        $methodLookup = FixedMethodMap::lookup($expression);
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
            ...($methodLookup !== null && FixedMethodMap::isFixedMap($methodLookup->var) ? ['methodMapSafe' => true] : []),
            ...($methodLookup !== null && $methodLookup->var instanceof Expr\Variable && is_string($methodLookup->var->name)
                ? ['methodMapOffset' => $expression->getStartTokenPos()] : []),
            ...($lookup !== null && $lookup->var instanceof Expr\Variable && is_string($lookup->var->name)
                ? ['fixedMapOffset' => $expression->getStartTokenPos()] : []),
        ];
    }
}
