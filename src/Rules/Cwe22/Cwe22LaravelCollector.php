<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe22;

use Perturbatio\PhpstanCwe\LaravelRouteParameters;
use PhpParser\Node;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Type\ObjectType;

final class Cwe22LaravelCollector extends Cwe22Collector
{
    public function __construct(ReflectionProvider $reflectionProvider)
    {
        parent::__construct($reflectionProvider, true);
    }

    public function processNode(Node $node, Scope $scope): ?array
    {
        if ($node instanceof StaticCall) {
            $parameters = LaravelRouteParameters::fromCall($node, $scope);
            if ($parameters !== []) {
                $assignments = [];
                foreach ($parameters as $parameter) {
                    $assignments[] = [
                        'kind' => 'assignment',
                        'scope' => $this->scopeName($scope),
                        'offset' => $parameter['offset'],
                        'startOffset' => $parameter['offset'],
                        'variable' => $parameter['variable'],
                        'request' => true,
                        'variables' => [],
                    ];
                }

                return ['kind' => 'many', 'events' => $assignments];
            }
        }

        return parent::processNode($node, $scope);
    }

    /**
     * @return array<string, \PhpParser\Node\Expr>
     */
    protected function pathArguments(Node $node, Scope $scope): array
    {
        $nativeArguments = parent::pathArguments($node, $scope);
        if ($nativeArguments !== []) {
            return $nativeArguments;
        }

        if ($node instanceof StaticCall && $node->class instanceof Name
            && $node->name instanceof Identifier && !$node->isFirstClassCallable()
            && $this->isFileFacade($node->class, $scope)
        ) {
            return $this->selectedArguments(
                $node->args,
                $this->positions(strtolower($node->name->toString())),
            );
        }

        if ($node instanceof MethodCall && $node->name instanceof Identifier
            && !$node->isFirstClassCallable()
            && (new ObjectType('Illuminate\\Filesystem\\Filesystem'))
                ->isSuperTypeOf($scope->getType($node->var))->yes()
        ) {
            return $this->selectedArguments(
                $node->args,
                $this->positions(strtolower($node->name->toString())),
            );
        }

        if ($node instanceof MethodCall && $node->name instanceof Identifier
            && strtolower($node->name->toString()) === 'file'
            && !$node->isFirstClassCallable()
            && (new ObjectType('Illuminate\\Contracts\\Routing\\ResponseFactory'))
                ->isSuperTypeOf($scope->getType($node->var))->yes()
        ) {
            return $this->selectedArguments(
                $node->args,
                [0 => ['label' => 'file', 'names' => ['file']]],
            );
        }

        return [];
    }

    private function isFileFacade(Name $class, Scope $scope): bool
    {
        if (strtolower($scope->resolveName($class)) === 'illuminate\\support\\facades\\file') {
            return true;
        }

        return $class->isUnqualified() && strtolower($class->toString()) === 'file';
    }

    /**
     * @return array<int, array{label: string, names: list<string>}>
     */
    private function positions(string $method): array
    {
        return match ($method) {
            'get', 'sharedget', 'put', 'append', 'prepend', 'delete', 'exists',
            'missing', 'size', 'lastmodified', 'type', 'mimetype' => [
                0 => ['label' => 'path', 'names' => ['path']],
            ],
            'copy', 'move' => [
                0 => ['label' => 'source', 'names' => ['path']],
                1 => ['label' => 'target', 'names' => ['target']],
            ],
            default => [],
        };
    }
}
