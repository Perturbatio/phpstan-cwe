<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe94;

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
 * @phpstan-type Cwe94Facts array{request: bool, decoded: bool, constant: bool, php: bool, blade: bool, variables: list<string>, codeVariables: list<string>, compiledVariables: list<string>}
 * @phpstan-type Cwe94Assignment array{kind: 'assignment', scope: string, offset: int, startOffset: int, variable: string, expression: string, request: bool, decoded?: bool, constant: bool, php: bool, blade: bool, variables: list<string>, codeVariables: list<string>, compiledVariables: list<string>, streamPath?: string}
 * @phpstan-type Cwe94Sink array{kind: 'sink', scope: string, offset: int, endOffset?: int, line: int, expression: string, request: bool, decoded?: bool, constant: bool, php: bool, blade: bool, variables: list<string>, codeVariables: list<string>, compiledVariables: list<string>, path?: string, disk?: string, load?: bool, includedInputOnly?: bool, stream?: string, streamClose?: string}
 * @phpstan-type Cwe94Scope array{kind: 'scope', scope: string, offset: int, endOffset: int}
 * @implements Collector<Node, Cwe94Assignment|Cwe94Sink|Cwe94Scope|null>
 */
final class Cwe94Collector implements Collector
{
    public function __construct(
        private readonly ReflectionProvider $reflectionProvider,
        private readonly bool $checkLaravel = false,
    ) {
    }

    public function getNodeType(): string
    {
        return Node::class;
    }

    /** @return Cwe94Assignment|Cwe94Sink|Cwe94Scope|null */
    public function processNode(Node $node, Scope $scope): ?array
    {
        $scopeName = $scope->getClassReflection()?->getName() . '::' . ($scope->getFunctionName() ?? 'file');
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            return [
                'kind' => 'scope',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'endOffset' => $node->getEndTokenPos(),
            ];
        }

        if (($node instanceof Expr\Assign || $node instanceof Expr\AssignOp\Concat)
            && $node->var instanceof Expr\Variable && is_string($node->var->name)
        ) {
            $facts = $this->expressionFacts($node->expr, $scope);
            if ($node instanceof Expr\AssignOp\Concat) {
                $facts['variables'][] = $node->var->name;
                $facts['codeVariables'][] = $node->var->name;
                $facts['constant'] = false;
            }

            return [
                'kind' => 'assignment',
                'scope' => $scopeName,
                'offset' => $node->getEndTokenPos(),
                'startOffset' => $node->getStartTokenPos(),
                'variable' => $node->var->name,
                'expression' => ExpressionText::of($node),
                ...$facts,
                ...($node instanceof Expr\Assign ? $this->streamOpenFacts($node->expr, $scope) : []),
            ];
        }

        if (!$node instanceof Expr) {
            return null;
        }
        if ($node instanceof Expr\Include_) {
            $storagePath = $this->storageLoadPath($node->expr, $scope);
            $path = $storagePath['path'] ?? $this->singlePath($node->expr, $scope);
            if ($path === null) {
                return null;
            }

            return [
                'kind' => 'sink',
                'scope' => $scopeName,
                'offset' => $node->getStartTokenPos(),
                'endOffset' => $node->getEndTokenPos(),
                'line' => $node->getStartLine(),
                'expression' => ExpressionText::of($node),
                'request' => false,
                'constant' => false,
                'php' => false,
                'blade' => false,
                'variables' => [],
                'codeVariables' => [],
                'compiledVariables' => [],
                'path' => $path,
                ...($storagePath === null ? [] : ['disk' => $storagePath['disk']]),
                'load' => true,
            ];
        }
        $streamEvent = $this->streamEvent($node, $scope, $scopeName);
        if ($streamEvent !== null) {
            return $streamEvent;
        }
        $args = $this->writeArguments($node, $scope);
        if ($args === null) {
            return null;
        }

        $pathType = $scope->getType($args['filename']);
        $paths = $pathType->getConstantStrings();
        if (!$pathType->isConstantValue()->yes() || $paths === []) {
            return null;
        }
        $facts = $this->expressionFacts($args['data'], $scope);
        $nativePath = $node instanceof Expr\FuncCall ? $this->singlePath($args['filename'], $scope) : null;
        $disk = $node instanceof Expr\MethodCall ? $this->storageDiskName($node->var, $scope) : null;
        $path = $nativePath ?? ($disk === null ? null : $this->singlePath($args['filename'], $scope));
        $isPhpPath = true;
        foreach ($paths as $pathValue) {
            $isPhpPath = $isPhpPath && str_ends_with($pathValue->getValue(), '.php');
        }
        if (!$isPhpPath && ($nativePath === null || (!$facts['request'] && $facts['variables'] === []))) {
            return null;
        }
        if (!$facts['php'] && $facts['codeVariables'] === [] && $facts['compiledVariables'] === [] && $path === null) {
            return null;
        }

        return [
            'kind' => 'sink',
            'scope' => $scopeName,
            'offset' => $node->getStartTokenPos(),
            'endOffset' => $node->getEndTokenPos(),
            'line' => $node->getStartLine(),
            'expression' => ExpressionText::of($node),
            ...$facts,
            ...($path === null ? [] : ['path' => $path]),
            ...($disk === null || $path === null ? [] : ['disk' => $disk]),
            ...($isPhpPath ? [] : ['includedInputOnly' => true]),
        ];
    }

    /** @return array{streamPath?: string} */
    private function streamOpenFacts(Expr $expression, Scope $scope): array
    {
        if (!$expression instanceof Expr\FuncCall || !$expression->name instanceof Node\Name || $expression->isFirstClassCallable()) {
            return [];
        }
        $function = $this->reflectionProvider->resolveFunctionName($expression->name, $scope);
        if ($function === null || strtolower($function) !== 'fopen') {
            return [];
        }
        $arguments = CallArguments::bindNames($expression->getArgs(), ['filename', 'mode', 'use_include_path', 'context']);
        if ($arguments === null || !isset($arguments['filename'], $arguments['mode'])) {
            return [];
        }
        $path = $this->singlePath($arguments['filename'], $scope);
        $mode = $this->singlePath($arguments['mode'], $scope);
        if ($path === null || $mode === null || preg_match('/^(?:[waxc][bte+]*|r[bte]*\\+[bte]*)$/', $mode) !== 1) {
            return [];
        }

        return ['streamPath' => $path];
    }

    /** @return Cwe94Sink|null */
    private function streamEvent(Expr $node, Scope $scope, string $scopeName): ?array
    {
        if (!$node instanceof Expr\FuncCall || !$node->name instanceof Node\Name || $node->isFirstClassCallable()) {
            return null;
        }
        $function = $this->reflectionProvider->resolveFunctionName($node->name, $scope);
        if ($function === null || !in_array(strtolower($function), ['fwrite', 'fputs', 'fclose'], true)) {
            return null;
        }
        $isClose = strtolower($function) === 'fclose';
        $arguments = CallArguments::bindNames($node->getArgs(), $isClose ? ['stream'] : ['stream', 'data', 'length']);
        if ($arguments === null || !isset($arguments['stream'])
            || !$arguments['stream'] instanceof Expr\Variable || !is_string($arguments['stream']->name)
            || (!$isClose && !isset($arguments['data']))
        ) {
            return null;
        }
        $facts = $isClose
            ? ['request' => false, 'constant' => false, 'php' => false, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => []]
            : $this->expressionFacts($arguments['data'], $scope);

        return [
            'kind' => 'sink',
            'scope' => $scopeName,
            'offset' => $node->getStartTokenPos(),
            'endOffset' => $node->getEndTokenPos(),
            'line' => $node->getStartLine(),
            'expression' => ExpressionText::of($node),
            ...$facts,
            ...($isClose ? ['streamClose' => $arguments['stream']->name] : ['stream' => $arguments['stream']->name, 'includedInputOnly' => true]),
        ];
    }

    /** @return array{disk: string, path: string}|null */
    private function storageLoadPath(Expr $expression, Scope $scope): ?array
    {
        if (!$expression instanceof Expr\MethodCall
            || !$expression->name instanceof Node\Identifier
            || strtolower($expression->name->toString()) !== 'path'
            || $expression->isFirstClassCallable()
        ) {
            return null;
        }
        $disk = $this->storageDiskName($expression->var, $scope);
        $arguments = CallArguments::bindNames($expression->getArgs(), ['path']);
        if ($disk === null || $arguments === null || !isset($arguments['path'])) {
            return null;
        }
        $path = $this->singlePath($arguments['path'], $scope);

        return $path === null ? null : ['disk' => $disk, 'path' => $path];
    }

    private function storageDiskName(Expr $expression, Scope $scope): ?string
    {
        if (!$this->checkLaravel
            || !$expression instanceof Expr\StaticCall
            || !$expression->class instanceof Node\Name
            || strtolower($scope->resolveName($expression->class)) !== 'illuminate\\support\\facades\\storage'
            || !$expression->name instanceof Node\Identifier
            || strtolower($expression->name->toString()) !== 'disk'
            || $expression->isFirstClassCallable()
        ) {
            return null;
        }
        $arguments = CallArguments::bindNames($expression->getArgs(), ['name']);

        return $arguments === null || !isset($arguments['name']) ? null : $this->singlePath($arguments['name'], $scope);
    }

    private function singlePath(Expr $expression, Scope $scope): ?string
    {
        $type = $scope->getType($expression);
        $paths = $type->getConstantStrings();

        return $type->isConstantValue()->yes() && count($paths) === 1 ? $paths[0]->getValue() : null;
    }

    /** @return array{filename: Expr, data: Expr}|null */
    private function writeArguments(Expr $node, Scope $scope): ?array
    {
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name && !$node->isFirstClassCallable()) {
            $function = $this->reflectionProvider->resolveFunctionName($node->name, $scope);
            if ($function === null || strtolower($function) !== 'file_put_contents') {
                return null;
            }
            $arguments = CallArguments::bindNames($node->getArgs(), ['filename', 'data', 'flags', 'context']);
            return $arguments !== null && isset($arguments['filename'], $arguments['data'])
                ? ['filename' => $arguments['filename'], 'data' => $arguments['data']]
                : null;
        }

        if (!$this->checkLaravel
            || !($node instanceof Expr\StaticCall || $node instanceof Expr\MethodCall)
            || !$node->name instanceof Node\Identifier
            || strtolower($node->name->toString()) !== 'put'
            || $node->isFirstClassCallable()
        ) {
            return null;
        }

        if ($node instanceof Expr\StaticCall) {
            if (!$node->class instanceof Node\Name
                || strtolower($scope->resolveName($node->class)) !== 'illuminate\\support\\facades\\storage'
            ) {
                return null;
            }
        } else {
            $type = $scope->getType($node->var);
            if (!(new ObjectType('Illuminate\\Contracts\\Filesystem\\Filesystem'))->isSuperTypeOf($type)->yes()
                && !(new ObjectType('Illuminate\\Filesystem\\FilesystemAdapter'))->isSuperTypeOf($type)->yes()
                && !(new ObjectType('Illuminate\\Filesystem\\Filesystem'))->isSuperTypeOf($type)->yes()
            ) {
                return null;
            }
        }

        $arguments = CallArguments::bindNames($node->getArgs(), ['path', 'contents', 'options', 'lock']);
        return $arguments !== null && isset($arguments['path'], $arguments['contents'])
            ? ['filename' => $arguments['path'], 'data' => $arguments['contents']]
            : null;
    }

    /** @return Cwe94Facts */
    private function expressionFacts(Expr $expression, Scope $scope): array
    {
        $variables = [];
        $request = RequestInput::inFilePath(
            $expression,
            $scope,
            $this->reflectionProvider,
            static function (string $variable) use (&$variables): bool {
                $variables[] = $variable;
                return false;
            },
            $this->checkLaravel,
        );

        [$compiledPhp, $compiledVariables] = $this->bladeCompilationFacts($expression, $scope);

        return [
            'request' => $request,
            'decoded' => $this->containsDecodedData($expression, $scope),
            'constant' => $scope->getType($expression)->isConstantValue()->yes(),
            'php' => $this->hasPhpCode($expression, $scope) || $compiledPhp,
            'blade' => $this->hasBladeCode($expression, $scope),
            'variables' => array_values(array_unique($variables)),
            'codeVariables' => array_values(array_unique($this->codeVariables($expression))),
            'compiledVariables' => array_values(array_unique($compiledVariables)),
        ];
    }

    private function containsDecodedData(Node $node, Scope $scope): bool
    {
        if ($node instanceof Expr\Closure || $node instanceof Expr\ArrowFunction) {
            return false;
        }
        if ($node instanceof Expr\Ternary) {
            return $this->containsDecodedData($node->if ?? $node->cond, $scope)
                || $this->containsDecodedData($node->else, $scope);
        }
        if ($node instanceof Expr\Match_) {
            foreach ($node->arms as $arm) {
                if ($this->containsDecodedData($arm->body, $scope)) {
                    return true;
                }
            }

            return false;
        }
        if ($node instanceof Expr\FuncCall && $node->name instanceof Node\Name && !$node->isFirstClassCallable()) {
            $function = $this->reflectionProvider->resolveFunctionName($node->name, $scope);
            if ($function !== null && in_array(strtolower($function), ['json_decode', 'base64_decode', 'urldecode', 'rawurldecode'], true)
                && $node->getArgs() !== []
            ) {
                return true;
            }
        }
        foreach ($node->getSubNodeNames() as $name) {
            $child = $node->$name;
            if ($child instanceof Node && $this->containsDecodedData($child, $scope)) {
                return true;
            }
            if (is_array($child)) {
                foreach ($child as $item) {
                    if ($item instanceof Node && $this->containsDecodedData($item, $scope)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /** @return array{bool, list<string>} */
    private function bladeCompilationFacts(Expr $expression, Scope $scope): array
    {
        if (!$this->checkLaravel) {
            return [false, []];
        }
        if ($expression instanceof Expr\BinaryOp\Concat) {
            [$leftPhp, $leftVariables] = $this->bladeCompilationFacts($expression->left, $scope);
            [$rightPhp, $rightVariables] = $this->bladeCompilationFacts($expression->right, $scope);

            return [$leftPhp || $rightPhp, [...$leftVariables, ...$rightVariables]];
        }
        if (!($expression instanceof Expr\StaticCall || $expression instanceof Expr\MethodCall)
            || !$expression->name instanceof Node\Identifier
            || strtolower($expression->name->toString()) !== 'compilestring'
            || $expression->isFirstClassCallable()
        ) {
            return [false, []];
        }
        if ($expression instanceof Expr\StaticCall) {
            if (!$expression->class instanceof Node\Name
                || strtolower($scope->resolveName($expression->class)) !== 'illuminate\\support\\facades\\blade'
            ) {
                return [false, []];
            }
        } elseif (!(new ObjectType('Illuminate\\View\\Compilers\\BladeCompiler'))->isSuperTypeOf($scope->getType($expression->var))->yes()) {
            return [false, []];
        }
        $arguments = CallArguments::bindNames($expression->getArgs(), ['value']);
        if ($arguments === null || !isset($arguments['value']) || $scope->getType($arguments['value'])->isConstantValue()->yes()) {
            return [false, []];
        }
        $template = $arguments['value'];

        return [
            $this->hasBladeCode($template, $scope) || $this->hasPhpCode($template, $scope),
            $this->codeVariables($template),
        ];
    }

    private function hasBladeCode(Node $node, Scope $scope): bool
    {
        if ($node instanceof Expr) {
            $type = $scope->getType($node);
            if ($type->isConstantValue()->yes()) {
                foreach ($type->getConstantStrings() as $string) {
                    if ($this->hasBladeEcho($string->getValue())) {
                        return true;
                    }
                }

                return false;
            }
        }
        if ($node instanceof Node\InterpolatedStringPart) {
            return $this->hasBladeEcho($node->value);
        }
        if ($node instanceof Expr\Ternary) {
            return $this->hasBladeCode($node->if ?? $node->cond, $scope)
                || $this->hasBladeCode($node->else, $scope);
        }
        if ($node instanceof Expr\BinaryOp\Coalesce) {
            return $this->hasBladeCode($node->left, $scope) || $this->hasBladeCode($node->right, $scope);
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            return $this->hasBladeCode($node->left, $scope) || $this->hasBladeCode($node->right, $scope);
        }
        if ($node instanceof Node\Scalar\InterpolatedString) {
            foreach ($node->parts as $part) {
                if ($part instanceof Node\InterpolatedStringPart && $this->hasBladeCode($part, $scope)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function hasBladeEcho(string $text): bool
    {
        $visible = preg_replace(
            '/\\{\\{--.*?(?:--\\}\\}|$)|@verbatim\\b.*?(?:@endverbatim\\b|$)/s',
            ' ',
            $text,
        );
        if ($visible === null) {
            throw new \RuntimeException('Cannot scan Blade template text.');
        }

        return preg_match('/(?<![@{])\\{\\{(?![-{]).+?\\}\\}|(?<!@)\\{!!.+?!!\\}/s', $visible) === 1;
    }

    /** @return list<string> */
    private function codeVariables(Node $node): array
    {
        if ($node instanceof Expr\Variable && is_string($node->name)) {
            return [$node->name];
        }
        if ($node instanceof Expr\Ternary) {
            return [...$this->codeVariables($node->if ?? $node->cond), ...$this->codeVariables($node->else)];
        }
        if ($node instanceof Expr\BinaryOp\Coalesce) {
            return [...$this->codeVariables($node->left), ...$this->codeVariables($node->right)];
        }
        if ($node instanceof Expr\BinaryOp\Concat) {
            return [...$this->codeVariables($node->left), ...$this->codeVariables($node->right)];
        }
        if ($node instanceof Node\Scalar\InterpolatedString) {
            $variables = [];
            foreach ($node->parts as $part) {
                array_push($variables, ...$this->codeVariables($part));
            }
            return $variables;
        }
        return [];
    }

    private function hasPhpCode(Node $node, Scope $scope): bool
    {
        if ($node instanceof Expr) {
            $type = $scope->getType($node);
            if ($type->isConstantValue()->yes()) {
                foreach ($type->getConstantStrings() as $string) {
                    if (preg_match('/<\\?(?:php(?:\\s|$)|=)/i', $string->getValue()) === 1) {
                        return true;
                    }
                }
                return false;
            }
        }

        if ($node instanceof Node\InterpolatedStringPart) {
            return preg_match('/<\\?(?:php(?:\\s|$)|=)/i', $node->value) === 1;
        }

        if ($node instanceof Expr\Ternary) {
            return $this->hasPhpCode($node->if ?? $node->cond, $scope)
                || $this->hasPhpCode($node->else, $scope);
        }
        if ($node instanceof Expr\BinaryOp\Coalesce) {
            return $this->hasPhpCode($node->left, $scope) || $this->hasPhpCode($node->right, $scope);
        }

        if ($node instanceof Expr\BinaryOp\Concat) {
            return $this->hasPhpCode($node->left, $scope) || $this->hasPhpCode($node->right, $scope);
        }

        if ($node instanceof Node\Scalar\InterpolatedString) {
            foreach ($node->parts as $part) {
                if ($part instanceof Node\InterpolatedStringPart && $this->hasPhpCode($part, $scope)) {
                    return true;
                }
            }
        }

        return false;
    }
}
