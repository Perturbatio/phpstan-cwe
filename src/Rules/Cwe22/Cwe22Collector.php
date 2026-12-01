<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe22;

use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use Perturbatio\PhpstanCwe\RequestInput;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\ArgPlaceholder;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\ArrowFunction;
use PhpParser\Node\Expr\Assign;
use PhpParser\Node\Expr\AssignOp\Concat;
use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\VariadicPlaceholder;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Reflection\ReflectionProvider;

/**
 * @phpstan-type Cwe22Assignment array{kind: 'assignment', scope: string, offset: int, startOffset: int, variable: string, request: bool, variables: list<string>}
 * @phpstan-type Cwe22Sink array{kind: 'sink', scope: string, offset: int, startOffset: int, line: int, expression: string, request: bool, variables: list<string>}
 * @phpstan-type Cwe22Scope array{kind: 'scope', scope: string, offset: int, endOffset: int}
 * @phpstan-type Cwe22Many array{kind: 'many', events: list<Cwe22FlowEvent>}
 * @phpstan-type Cwe22FlowEvent Cwe22Assignment|Cwe22Sink
 * @phpstan-type Cwe22Event Cwe22FlowEvent|Cwe22Scope|Cwe22Many
 * @implements Collector<Node, Cwe22Event|null>
 */
class Cwe22Collector implements Collector
{
    public function __construct(
        protected readonly ReflectionProvider $reflectionProvider,
        private readonly bool $includeLaravelInput = false,
    ) {
    }

    public function getNodeType(): string
    {
        return Node::class;
    }

    /** @return Cwe22Event|null */
    public function processNode(Node $node, Scope $scope): ?array
    {
        if ($node instanceof Closure || $node instanceof ArrowFunction) {
            return [
                'kind' => 'scope',
                'scope' => $this->scopeName($scope),
                'offset' => $node->getStartTokenPos(),
                'endOffset' => $node->getEndTokenPos(),
            ];
        }

        if (($node instanceof Assign || $node instanceof Concat)
            && $node->var instanceof Variable
            && is_string($node->var->name)
        ) {
            $facts = $this->pathFacts($node->expr, $scope);
            if ($node instanceof Concat && !in_array($node->var->name, $facts['variables'], true)) {
                $facts['variables'][] = $node->var->name;
            }

            return [
                'kind' => 'assignment',
                'scope' => $this->scopeName($scope),
                'offset' => $node->getEndTokenPos(),
                'startOffset' => $node->getStartTokenPos(),
                'variable' => $node->var->name,
                ...$facts,
            ];
        }

        $paths = $this->pathArguments($node, $scope);
        if ($paths === []) {
            return null;
        }

        $events = [];
        foreach ($paths as $label => $path) {
            $events[] = [
                'kind' => 'sink',
                'scope' => $this->scopeName($scope),
                'offset' => $node->getStartTokenPos(),
                'startOffset' => $node->getStartTokenPos(),
                'line' => $node->getStartLine(),
                'expression' => $label . ': ' . ExpressionText::of($path),
                ...$this->pathFacts($path, $scope),
            ];
        }

        return count($events) === 1
            ? $events[0]
            : ['kind' => 'many', 'events' => $events];
    }

    /**
     * @return array<string, Expr>
     */
    protected function pathArguments(Node $node, Scope $scope): array
    {
        if (!$node instanceof FuncCall || !$node->name instanceof Name || $node->isFirstClassCallable()) {
            return [];
        }

        $function = $this->reflectionProvider->resolveFunctionName($node->name, $scope);
        if ($function === null) {
            return [];
        }

        $arguments = match (strtolower($function)) {
            'file_get_contents', 'file_put_contents', 'fopen', 'readfile', 'unlink' => [
                0 => ['label' => 'filename', 'names' => ['filename']],
            ],
            'mkdir', 'rmdir', 'scandir' => [
                0 => ['label' => 'directory', 'names' => ['directory']],
            ],
            'copy', 'rename', 'move_uploaded_file' => [
                0 => ['label' => 'source', 'names' => ['from', 'source', 'filename', 'pathname']],
                1 => ['label' => 'target', 'names' => ['to', 'destination', 'target']],
            ],
            default => [],
        };

        return $this->selectedArguments($node->args, $arguments);
    }

    /**
     * @param array<Arg|ArgPlaceholder|VariadicPlaceholder> $arguments
     * @param array<int, array{label: string, names: list<string>}> $positions
     * @return array<string, Expr>
     */
    protected function selectedArguments(array $arguments, array $positions): array
    {
        $selected = [];
        $position = 0;
        foreach ($arguments as $argument) {
            if (!$argument instanceof Arg) {
                $position++;
                continue;
            }

            if ($argument->name === null) {
                $argumentPosition = $position++;
            } else {
                $argumentName = strtolower($argument->name->toString());
                $argumentPosition = null;
                foreach ($positions as $candidatePosition => $candidate) {
                    if (in_array($argumentName, $candidate['names'], true)) {
                        $argumentPosition = $candidatePosition;
                        break;
                    }
                }
                if ($argumentPosition === null) {
                    continue;
                }
            }

            if (isset($positions[$argumentPosition])) {
                $selected[$positions[$argumentPosition]['label']] = $argument->value;
            }
        }

        return $selected;
    }

    /**
     * @return array{request: bool, variables: list<string>}
     */
    protected function pathFacts(Node $path, Scope $scope): array
    {
        $variables = [];
        $request = RequestInput::inFilePath(
            $path,
            $scope,
            $this->reflectionProvider,
            static function (string $variable) use (&$variables): bool {
                $variables[] = $variable;

                return false;
            },
            $this->includeLaravelInput,
        );

        return [
            'request' => $request,
            'variables' => array_values(array_unique($variables)),
        ];
    }

    protected function scopeName(Scope $scope): string
    {
        return ($scope->getClassReflection()?->getName() ?? '') . '::' . ($scope->getFunctionName() ?? 'file');
    }
}
