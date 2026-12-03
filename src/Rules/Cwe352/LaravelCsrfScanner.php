<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe352;

use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;

/**
 * @phpstan-type Finding array{line: int, identity: string, probability: int, usesSanctum?: bool}
 * @phpstan-type ScannedFinding array{file: string, line: int, identity: string, probability: int, usesSanctum?: bool}
 */
final class LaravelCsrfScanner
{
    /** @var array<string, Stmt\Class_> */
    private array $classes = [];

    /**
     * @param array<string, string> $middlewareAliases
     */
    public function __construct(private readonly array $middlewareAliases = [])
    {
    }

    /**
     * @param array<string, array<Stmt>> $files
     * @return array<string, list<Finding>>
     */
    public function scan(array $files): array
    {
        $this->findings = [];
        $this->classes = [];
        $resolvedFiles = [];
        foreach ($files as $file => $nodes) {
            $resolved = (new NodeTraverser(new NameResolver()))->traverse($nodes);
            $this->index($resolved);
            $resolvedFiles[$file] = $resolved;
        }
        foreach ($resolvedFiles as $file => $nodes) {
            $this->routes($nodes, $file, [], [], false);
        }
        $results = [];
        foreach ($this->findings as $finding) {
            $results[$finding['file']][] = [
                'line' => $finding['line'],
                'identity' => $finding['identity'],
                'probability' => $finding['probability'],
                ...isset($finding['usesSanctum']) ? ['usesSanctum' => $finding['usesSanctum']] : [],
            ];
        }

        return $results;
    }

    /** @var list<ScannedFinding> */
    private array $findings = [];

    /** @param array<Node> $nodes */
    private function index(array $nodes): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Stmt\Namespace_) {
                $this->index($node->stmts);
            } elseif ($node instanceof Stmt\Class_ && $node->name !== null) {
                $name = ($node->namespacedName ?? $node->name)->toString();
                $this->classes[strtolower($name)] = $node;
            }
        }
    }

    /**
     * @param array<Node> $nodes
     * @param list<string> $inheritedMiddleware
     * @param list<string> $inheritedExclusions
     */
    private function routes(array $nodes, string $file, array $inheritedMiddleware, array $inheritedExclusions, bool $inheritedUnknown): void
    {
        foreach ($nodes as $node) {
            if ($node instanceof Stmt\Expression) {
                $this->route($node->expr, $file, $inheritedMiddleware, $inheritedExclusions, $inheritedUnknown);
            } else {
                foreach ($node->getSubNodeNames() as $name) {
                    $child = $node->$name;
                    if ($child instanceof Node) {
                        $this->routes([$child], $file, $inheritedMiddleware, $inheritedExclusions, $inheritedUnknown);
                    } elseif (is_array($child)) {
                        foreach ($child as $childNode) {
                            if ($childNode instanceof Node) {
                                $this->routes([$childNode], $file, $inheritedMiddleware, $inheritedExclusions, $inheritedUnknown);
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * @param list<string> $inheritedMiddleware
     * @param list<string> $inheritedExclusions
     */
    private function route(Expr $expression, string $file, array $inheritedMiddleware, array $inheritedExclusions, bool $inheritedUnknown): void
    {
        $calls = [];
        $base = $expression;
        while ($base instanceof Expr\MethodCall) {
            array_unshift($calls, $base);
            $base = $base->var;
        }
        if (!$base instanceof Expr\StaticCall || !$base->class instanceof Name || !$this->isRouteFacade($base->class)) {
            return;
        }
        if (!$base->name instanceof Identifier) {
            if (count($base->getArgs()) >= 2) {
                $this->findings[] = [
                    'file' => $file,
                    'line' => $base->getStartLine(),
                    'identity' => 'dynamic route registration',
                    'probability' => 35,
                ];
            }
            return;
        }
        array_unshift($calls, $base);

        $middleware = $inheritedMiddleware;
        $excludedMiddleware = $inheritedExclusions;
        $unknown = $inheritedUnknown;
        $group = null;
        $routeRegistration = null;
        foreach ($calls as $call) {
            if (!$call->name instanceof Identifier) {
                $unknown = true;
                continue;
            }
            $method = strtolower($call->name->toString());
            if ($method === 'middleware') {
                $added = $this->strings($this->argument($call, 0, 'middleware'));
                if ($added === null) {
                    $unknown = true;
                } else {
                    array_push($middleware, ...$added);
                }
            } elseif ($method === 'withoutmiddleware') {
                $removed = $this->strings($this->argument($call, 0, 'middleware'));
                if ($removed === null) {
                    $unknown = true;
                } else {
                    array_push($excludedMiddleware, ...$removed);
                }
            } elseif ($method === 'group') {
                $group = $this->argument($call, 0, 'callback');
                if ($group instanceof Expr\Array_) {
                    $attributes = $group;
                    $group = $this->argument($call, 1, 'routes');
                    foreach ($attributes->items as $item) {
                        if ($item->key instanceof Scalar\String_ && $item->key->value === 'middleware') {
                            $added = $this->strings($item->value);
                            if ($added === null) {
                                $unknown = true;
                            } else {
                                array_push($middleware, ...$added);
                            }
                        }
                    }
                }
            } elseif (in_array($method, ['get', 'head', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'resource', 'apiresource'], true)) {
                $handlerPosition = $method === 'match' ? 2 : 1;
                $routeRegistration = [
                    'method' => $method,
                    'call' => $call,
                    'handler' => $this->argument($call, $handlerPosition, 'action'),
                ];
            } elseif (!in_array($method, ['name', 'prefix', 'domain', 'where', 'wherenumber', 'whereslug'], true)
                && ($routeRegistration['handler'] ?? null) === null && count($call->getArgs()) >= 2
            ) {
                $routeRegistration = [
                    'method' => 'custom',
                    'call' => $call,
                    'handler' => $this->argument($call, 1, 'action'),
                ];
                $unknown = true;
            } elseif (!in_array($method, ['name', 'prefix', 'domain', 'where', 'wherenumber', 'whereslug'], true)) {
                $unknown = true;
            }
        }

        if ($group instanceof Expr\Closure) {
            $this->routes($group->stmts, $file, $middleware, $excludedMiddleware, $unknown);
            return;
        }
        if ($group !== null) {
            $effectiveMiddleware = array_filter(
                $middleware,
                fn (string $name): bool => !$this->isExcluded($name, $excludedMiddleware),
            );
            $this->findings[] = [
                'file' => $file,
                'line' => $base->getStartLine(),
                'identity' => 'dynamic route group',
                'probability' => 35,
                ...$this->usesSanctum($effectiveMiddleware) ? ['usesSanctum' => true] : [],
            ];
            return;
        }
        if ($routeRegistration === null) {
            return;
        }

        $routeMethod = $routeRegistration['method'];
        $registrationCall = $routeRegistration['call'];
        $handler = $routeRegistration['handler'];
        if ($handler instanceof Expr\ConstFetch && strtolower($handler->name->toString()) === 'null') {
            $handler = null;
        }
        if ($handler === null) {
            return;
        }

        $effectiveMiddleware = array_filter(
            $middleware,
            fn (string $name): bool => !$this->isExcluded($name, $excludedMiddleware),
        );
        if (!$unknown && $this->hasCsrfProtection($effectiveMiddleware, $excludedMiddleware)) {
            return;
        }
        $probability = $this->probability($routeMethod, $registrationCall, $unknown, $effectiveMiddleware);
        $identity = $routeMethod . '(' . ExpressionText::of($this->argument(
            $registrationCall,
            $routeMethod === 'match' ? 1 : 0,
            'uri',
        ) ?? $handler) . ')';
        $this->findings[] = [
            'file' => $file,
            'line' => $registrationCall->getStartLine(),
            'identity' => $identity,
            'probability' => $probability,
            ...$this->usesSanctum($effectiveMiddleware) ? ['usesSanctum' => true] : [],
        ];
    }

    /** @param array<int, string> $middleware */
    private function usesSanctum(array $middleware): bool
    {
        foreach ($middleware as $name) {
            $parts = explode(':', $name, 2);
            if ($parts[0] === 'auth' && isset($parts[1]) && in_array('sanctum', explode(',', $parts[1]), true)) {
                return true;
            }
        }

        return false;
    }

    /** @param array<int, string> $middleware */
    private function probability(string $method, Expr\CallLike $call, bool $unknown, array $middleware): int
    {
        if ($unknown) {
            return 35;
        }
        if ($method === 'match') {
            $methods = $this->strings($this->argument($call, 0, 'methods'));
            return $methods === null ? 35 : $this->matchProbability($methods, $middleware);
        }
        if (in_array($method, ['post', 'put', 'patch', 'delete'], true)) {
            return $middleware === [] ? 85 : 55;
        }
        if ($method === 'apiresource') {
            return 35;
        }

        return 45;
    }

    /**
     * @param list<string> $methods
     * @param array<int, string> $middleware
     */
    private function matchProbability(array $methods, array $middleware): int
    {
        foreach ($methods as $method) {
            if (in_array(strtolower($method), ['post', 'put', 'patch', 'delete'], true)) {
                return $middleware === [] ? 85 : 55;
            }
        }

        return 45;
    }

    private function isRouteFacade(Name $name): bool
    {
        $class = strtolower($name->toString());
        return $class === 'illuminate\\support\\facades\\route'
            || ($class === 'route' && !isset($this->classes['route']));
    }

    /**
     * @param array<int, string> $middleware
     * @param list<string> $excluded
     */
    private function hasCsrfProtection(array $middleware, array $excluded): bool
    {
        foreach ($middleware as $name) {
            $resolved = $this->middlewareAliases[$name] ?? $name;
            $normalized = strtolower(ltrim($resolved, '\\'));
            if ($normalized === 'web'
                && !$this->excludesCsrfMiddleware($excluded)
            ) {
                return true;
            }
            if ($this->isCsrfMiddleware($resolved)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $excluded */
    private function excludesCsrfMiddleware(array $excluded): bool
    {
        foreach ($excluded as $name) {
            $resolved = $this->middlewareAliases[$name] ?? $name;
            if ($this->isCsrfMiddleware($resolved)) {
                return true;
            }
        }

        return false;
    }

    private function isCsrfMiddleware(string $middleware): bool
    {
        $normalized = strtolower($middleware);

        foreach (['verifycsrftoken', 'validatecsrftoken'] as $name) {
            if ($normalized === $name || str_ends_with($normalized, '\\' . $name)) {
                return true;
            }
        }

        return false;
    }

    /** @param list<string> $excluded */
    private function isExcluded(string $middleware, array $excluded): bool
    {
        $middlewareName = strtolower(ltrim($this->middlewareAliases[$middleware] ?? $middleware, '\\'));
        foreach ($excluded as $name) {
            if (strtolower(ltrim($this->middlewareAliases[$name] ?? $name, '\\')) === $middlewareName) {
                return true;
            }
        }

        return false;
    }

    /** @return list<string>|null */
    private function strings(?Expr $expression): ?array
    {
        if ($expression instanceof Scalar\String_) {
            return [$expression->value];
        }
        if ($expression instanceof Expr\ClassConstFetch && $expression->name instanceof Identifier
            && strtolower($expression->name->toString()) === 'class'
        ) {
            if (!$expression->class instanceof Name) {
                return null;
            }

            return [$expression->class->toString()];
        }
        if ($expression instanceof Expr\Array_) {
            $values = [];
            foreach ($expression->items as $item) {
                if ($item->unpack || $item->key !== null) {
                    return null;
                }
                $strings = $this->strings($item->value);
                if ($strings === null) {
                    return null;
                }
                array_push($values, ...$strings);
            }

            return $values;
        }

        return null;
    }

    private function argument(Expr\CallLike $call, int $position, string $name): ?Expr
    {
        foreach ($call->getArgs() as $argument) {
            if ($argument->name?->toString() === $name) {
                return $argument->value;
            }
        }
        $argument = $call->getArgs()[$position] ?? null;

        return $argument instanceof Node\Arg && $argument->name === null ? $argument->value : null;
    }
}
