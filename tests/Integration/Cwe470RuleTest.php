<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\RequestInput;
use Perturbatio\PhpstanCwe\Rules\Cwe470\ClassInstantiationPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\CallbackHelperPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\ClassLookupPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470ClosureFlow;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470FunctionFlow;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470Rule;
use Perturbatio\PhpstanCwe\Rules\Cwe470\DynamicMethodCallPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\DynamicMethodTargets;
use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedClassMap;
use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedClassMapCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedMethodMap;
use Perturbatio\PhpstanCwe\Rules\Cwe470\VariableFunctionCallPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\ReflectionInvocationPattern;
use PhpParser\Node;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Reflection\ExtendedMethodReflection;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;
use PHPStan\Type\BenevolentUnionType;
use PHPStan\Type\Constant\ConstantBooleanType;
use PHPStan\Type\Constant\ConstantIntegerType;
use PHPStan\Type\Constant\ConstantStringType;
use PHPStan\Type\MixedType;
use PHPStan\Type\IntegerType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\NullType;
use PHPStan\Type\UnionType;

class Cwe470RuleTestCase extends RuleTestCase
{
    use AnalysesWithoutFingerprints;

    public bool $checkLaravelInput = false;

    protected function getRule(): Rule
    {
        return new Cwe470Rule();
    }

    protected function getCollectors(): array
    {
        return [
            new Cwe470Collector($this->getContainer()->getByType(ReflectionProvider::class), new ClassInstantiationPattern(), $this->checkLaravelInput),
            new FixedClassMapCollector(),
            new CweIgnoreCollector(),
        ];
    }

    public function makeCollector(bool $laravel = false): Cwe470Collector
    {
        return new Cwe470Collector($this->getContainer()->getByType(ReflectionProvider::class), new ClassInstantiationPattern(), $laravel);
    }
}

uses(Cwe470RuleTestCase::class);

covers(Cwe470Rule::class, Cwe470Collector::class, Cwe470ClosureFlow::class, Cwe470FunctionFlow::class, ClassInstantiationPattern::class, CallbackHelperPattern::class, ClassLookupPattern::class, DynamicMethodCallPattern::class, DynamicMethodTargets::class, FixedClassMap::class, FixedClassMapCollector::class, FixedMethodMap::class, VariableFunctionCallPattern::class, ReflectionInvocationPattern::class, RequestInput::class, \Perturbatio\PhpstanCwe\CallArguments::class, \Perturbatio\PhpstanCwe\FixedMapVerifier::class);

it('checks callback helper targets and fixed function maps', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callback-targets.php'], $expected);
})->with(function (): array {
    $callback = 'CWE-470: Request input selects a callback to call. Select a callback from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $class = 'CWE-470: Request input selects a class for a callback. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $method = 'CWE-470: Request input selects a callback method to call. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $function = 'CWE-470: Request input selects a function to call. Select a function from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $creation = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$callback, 13], [$callback, 14], [$callback, 15], [$callback, 16], [$class, 17], [$method, 17], [$method, 18], [$callback, 24], [$function, 32], [$creation, 33], [$callback, 39], [$method, 46], [$callback, 49], [$callback, 52], [$callback, 53], [$method, 55], [$method, 56], [$callback, 57]];

    return ['PHP' => [false, $expected], 'Laravel' => [true, [...$expected, [$callback, 20]]]];
});

it('checks callback selectors in unpacked literal arguments', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callback-unpacking.php'], $expected);
})->with(function (): array {
    $callback = 'CWE-470: Request input selects a callback to call. Select a callback from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $class = 'CWE-470: Request input selects a class for a callback. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $method = 'CWE-470: Request input selects a callback method to call. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$callback, 9], [$callback, 10], [$class, 11], [$method, 11], [$method, 12], [$callback, 17], [$callback, 19], [$callback, 20], [$callback, 28]];

    return ['PHP' => [false, $expected], 'Laravel' => [true, [...$expected, [$callback, 13]]]];
});

it('reports known input in unresolved callback argument arrays', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callback-uncertain-unpacking.php'], $expected);
})->with(function (): array {
    $message = 'CWE-470: Request input may select a callback from an unpacked array. Check the callback against a fixed allow-list. Severity: high. Probability: 50%. https://cwe.mitre.org/data/definitions/470.html';

    return [
        'PHP' => [false, [[$message, 12], [$message, 14]]],
        'Laravel' => [true, [[$message, 12], [$message, 14], [$message, 19]]],
    ];
});

it('records only a single unpacked variable for an unresolved built-in callback helper', function (string $code, bool $isUncertain): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): ?string => $name->toString() === 'missing' ? null : $name->toString());
    $event = (new Cwe470Collector($provider, new ClassInstantiationPattern()))->processNode($node, $scope);
    expect(($event['sinks'][0]['pattern'] ?? null) === 'callback-uncertain')->toBe($isUncertain);
    if ($isUncertain) {
        expect($event['sinks'][0]['variables'])->toBe(['arguments'])
            ->and($event['sinks'][0]['targetIdentity'])->toBe(strtolower($node->name->toString()));
    }
})->with([
    ['call_user_func(...$arguments)', true],
    ['CALL_USER_FUNC_ARRAY(...$arguments)', true],
    ['forward_static_call(...$arguments)', true],
    ['forward_static_call_array(...$arguments)', true],
    ['call_user_func(...$arguments, ...$other)', false],
    ['call_user_func("strlen", ...$arguments)', false],
    ['call_user_func(...[$arguments])', false],
    ['call_user_func(...$object->arguments)', false],
    ['call_user_func(...$$name)', false],
    ['call_user_func(...)', false],
    ['other(...$arguments)', false],
    ['missing(...$arguments)', false],
]);

it('records the complete uncertain callback event', function (): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php call_user_func(...$arguments);')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('call_user_func');
    $offset = $node->getStartTokenPos();
    $event = (new Cwe470Collector($provider, new ClassInstantiationPattern()))->processNode($node, $scope);
    expect($event)->toBe([
        'kind' => 'sinks',
        'sinks' => [[
            'kind' => 'sink', 'scope' => '::file', 'offset' => $offset, 'startOffset' => $offset, 'line' => 1,
            'expression' => '$arguments', 'request' => false, 'variables' => ['arguments'],
            'pattern' => 'callback-uncertain', 'targetIdentity' => 'call_user_func',
        ]],
        'calls' => [[
            'kind' => 'namedCall', 'scope' => '::file', 'offset' => $offset,
            'target' => '::call_user_func', 'fallback' => '::call_user_func', 'arguments' => null,
        ]],
    ]);
});

it('does not treat other expressions with a name as unpacked variables', function (): void {
    $expression = new class () extends Node\Expr {
        public string $name = 'arguments';

        public function getSubNodeNames(): array
        {
            return ['name'];
        }

        public function getType(): string
        {
            return 'Expr_Test';
        }
    };
    $call = new Node\Expr\FuncCall(new Node\Name('call_user_func'), [new Node\Arg($expression, unpack: true)]);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('call_user_func');
    $event = (new Cwe470Collector($provider, new ClassInstantiationPattern()))->processNode($call, $this->createStub(Scope::class));
    expect($event['kind'])->toBe('namedCall');
});

it('does not use ordinary facts for an uncertain callback when a method map is fixed', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/callback-uncertain-unpacking.php';
    $assignment = ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'variable' => 'arguments', 'expression' => '$arguments', 'request' => true, 'variables' => [], 'methodMapSafe' => true];
    $sink = ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$arguments', 'request' => false, 'variables' => ['arguments'],
        'pattern' => 'callback-uncertain'];
    $node = new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink]]], false);
    expect((new Cwe470Rule())->processNode($node, $this->createStub(Scope::class)))->toBe([]);
});

it('filters uncertain callback reports and matches their ignore annotations', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/callback-uncertain-unpacking.php';
    $assignment = ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'variable' => 'arguments', 'expression' => '$arguments = [$_GET["callback"]]', 'request' => true, 'variables' => []];
    $sink = ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$arguments', 'request' => false, 'variables' => ['arguments'],
        'pattern' => 'callback-uncertain', 'targetIdentity' => 'call_user_func'];
    $node = new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink]]], false);
    $scope = $this->createStub(Scope::class);
    $finding = (new Cwe470Rule(50))->processNode($node, $scope)[0];
    $fingerprint = $finding->getMetadata()['fingerprint'];
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 3, 'startOffset' => 9, 'endOffset' => 11,
        'startLine' => 4, 'endLine' => 4, 'fingerprint' => $fingerprint, 'reason' => 'Approved callback'];
    $annotated = new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink], CweIgnoreCollector::class => [[$annotation]]]], false);

    expect($finding->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($finding->getLine())->toBe(4)
        ->and($finding->getMetadata())->toMatchArray(['cwe' => 470, 'severity' => 'high', 'probability' => 50, 'url' => 'https://cwe.mitre.org/data/definitions/470.html'])
        ->and($fingerprint)->toBe(CweFingerprint::make(470, [$file, '::file', 'callback-uncertain', 'call_user_func', '$arguments', '$arguments = [$_GET["callback"]]']))
        ->and((new Cwe470Rule(51))->processNode($node, $scope))->toBe([])
        ->and((new Cwe470Rule())->processNode($annotated, $scope))->toBe([])
        ->and((new Cwe470Rule(51))->processNode($annotated, $scope))->toBe([]);
});

it('follows callback helper arguments into known same-file functions and closures', function (bool $laravel): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callback-flow.php'], [[$message, 9], [$message, 19], [$message, 31]]);
})->with([false, true]);

it('extracts supported callback helper selectors', function (string $code, ?array $expected): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): ?string => $name->toString() === 'missing' ? null : $name->toString());
    $pattern = CallbackHelperPattern::identify($call, $scope, $provider);
    expect($pattern === null ? null : [$pattern['helper'], array_keys($pattern['targets'])])->toBe($expected);
})->with([
    ['call_user_func($callback)', ['call_user_func', ['callback']]],
    ['CALL_USER_FUNC_ARRAY(args: [], callback: $callback)', ['call_user_func_array', ['callback']]],
    ['forward_static_call([$_GET["class"], $_POST["method"]])', ['forward_static_call', ['callback-class', 'callback-method']]],
    ['forward_static_call_array([1 => "run", 0 => $class], [])', ['forward_static_call_array', ['callback-class', 'callback-method']]],
    ['call_user_func([$class])', ['call_user_func', ['callback']]],
    ['call_user_func([0 => $class, 0 => "run"])', ['call_user_func', ['callback']]],
    ['call_user_func(["class" => $class, "run"])', ['call_user_func', ['callback']]],
    ['call_user_func(["0" => $class, 1 => "run"])', ['call_user_func', ['callback']]],
    ['call_user_func([1 => "run"])', ['call_user_func', ['callback']]],
    ['call_user_func([0 => $class, 1 => "run", 2 => "extra"])', ['call_user_func', ['callback']]],
    ['call_user_func([$key => $class, "run"])', ['call_user_func', ['callback']]],
    ['call_user_func([...$values])', ['call_user_func', ['callback']]],
    ['call_user_func([&$class, "run"])', ['call_user_func', ['callback']]],
    ['call_user_func(callback: $callback, callback: $other)', null],
    ['call_user_func(...[$callback])', ['call_user_func', ['callback']]],
    ['call_user_func(...[], ...[$callback])', ['call_user_func', ['callback']]],
    ['call_user_func(...["callback" => $callback], ...["argument" => "value"])', ['call_user_func', ['callback']]],
    ['call_user_func_array(...["callback" => $callback, "args" => []])', ['call_user_func_array', ['callback']]],
    ['forward_static_call(...[[$class, "run"]])', ['forward_static_call', ['callback-class', 'callback-method']]],
    ['forward_static_call_array(...[["run", $method], []])', ['forward_static_call_array', ['callback-class', 'callback-method']]],
    ['call_user_func(...["0" => $callback])', ['call_user_func', ['callback']]],
    ['call_user_func(...[...[...[$callback]]])', ['call_user_func', ['callback']]],
    ['call_user_func(...[...["callback" => $callback]])', ['call_user_func', ['callback']]],
    ['call_user_func(...[...["callback" => $callback], "callback" => $other])', null],
    ['call_user_func(...[...$arguments])', null],
    ['call_user_func(...[$key => $callback])', null],
    ['call_user_func(...[&$callback])', null],
    ['call_user_func($callback, ...$arguments)', null],
    ['call_user_func(...["callback" => $callback], ...["callback" => $other])', null],
    ['call_user_func(...$arguments)', null],
    ['call_user_func(...)', null],
    ['call_user_func()', null],
    ['other($callback)', null],
    ['missing($callback)', null],
    ['$function($callback)', null],
    ['Other\call_user_func($callback)', null],
]);

it('records callback selector and original call events', function (): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php call_user_func($_GET["callback"], "argument");')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('call_user_func');
    $collector = new Cwe470Collector($provider, new ClassInstantiationPattern());
    $offset = $node->getStartTokenPos();
    expect($collector->processNode($node, $scope))->toBe([
        'kind' => 'sinks',
        'sinks' => [[
            'kind' => 'sink', 'scope' => '::file', 'offset' => $offset, 'startOffset' => $offset, 'line' => 1,
            'expression' => '$_GET["callback"]', 'request' => true, 'variables' => [],
            'pattern' => 'callback', 'targetIdentity' => 'call_user_func',
        ]],
        'calls' => [[
            'kind' => 'namedCall', 'scope' => '::file', 'offset' => $offset, 'target' => '::call_user_func',
            'fallback' => '::call_user_func', 'arguments' => [
                ['name' => null, 'expression' => '$_GET["callback"]', 'request' => true, 'variables' => []],
                ['name' => null, 'expression' => '"argument"', 'request' => false, 'variables' => []],
            ],
        ]],
    ]);
});

it('records supported callback body calls', function (string $code, ?array $expected): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static function (Node\Expr $expression) {
        return match (true) {
            $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
            $expression instanceof Node\Expr\Variable && $expression->name === 'object' => new ObjectType('Handler'),
            $expression instanceof Node\Expr\Variable && $expression->name === 'dynamic' => new ConstantStringType('Handler'),
            default => new MixedType(),
        };
    });
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $event = (new Cwe470Collector($provider, new ClassInstantiationPattern()))->processNode($node, $scope);
    $calls = $event['callbackCalls'] ?? null;
    $actual = $calls === null ? null : array_map(static fn (array $call): array => [
        $call['kind'], $call['target'] ?? $call['variable'], $call['requireFixed'] ?? false,
        array_map(static fn (array $argument): array => [$argument['name'], $argument['request']], $call['arguments']),
    ], $calls);
    expect($actual)->toBe($expected);
})->with([
    ['call_user_func("\\\\target", $_GET["class"])', [['namedCall', '::target', false, [[null, true]]]]],
    ['call_user_func($callback, class: $_GET["class"])', [['variableCall', 'callback', false, [['class', true]]]]],
    ['call_user_func_array("target", ["class" => $_GET["class"]])', [['namedCall', '::target', false, [['class', true]]]]],
    ['forward_static_call_array(args: [$_GET["class"]], callback: "target")', [['namedCall', '::target', false, [[null, true]]]]],
    ['call_user_func_array("target", $arguments)', null],
    ['call_user_func_array("target")', null],
    ['call_user_func_array("target", wrong: [])', null],
    ['call_user_func_array("target", [$_GET["class"]], [])', null],
    ['call_user_func_array("target", [...$arguments])', null],
    ['call_user_func([Handler::class, "run"], $_GET["class"])', [['namedCall', 'Handler::run', false, [[null, true]]]]],
    ['call_user_func([Handler::CLASS, "run"], $_GET["class"])', [['namedCall', 'Handler::run', false, [[null, true]]]]],
    ['call_user_func([$dynamic::class, "run"], $_GET["class"])', null],
    ['call_user_func([Handler::{$dynamic}, "run"], $_GET["class"])', null],
    ['call_user_func(["\\\\Handler", "run"], $_GET["class"])', [['namedCall', 'Handler::run', false, [[null, true]]]]],
    ['call_user_func([$object, "run"], $_GET["class"])', [['namedCall', 'Handler::run', true, [[null, true]]]]],
    ['call_user_func([$object, $_GET["method"]], $_GET["class"])', null],
    ['call_user_func($_GET["callback"], $_GET["class"])', null],
]);

it('keeps callback selector fingerprints separate and ignores only the matched finding', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/callback-targets.php';
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('call_user_func');
    $collector = new Cwe470Collector($provider, new ClassInstantiationPattern());
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php call_user_func([$_GET["class"], $_POST["method"]]);')[0]->expr;
    $event = $collector->processNode($node, $scope);
    $rule = new Cwe470Rule();
    $findings = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$event]]], false), $scope);
    $offset = $node->getStartTokenPos();
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 1, 'startOffset' => $offset,
        'endOffset' => $offset + 1, 'startLine' => 1, 'endLine' => 1,
        'fingerprint' => $findings[0]->getMetadata()['fingerprint'], 'reason' => 'Approved class'];
    $remaining = $rule->processNode(new CollectedDataNode([$file => [
        Cwe470Collector::class => [$event], CweIgnoreCollector::class => [[$annotation]],
    ]], false), $scope);

    expect($findings)->toHaveCount(2)
        ->and($findings[0]->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($findings[0]->getMetadata())->toMatchArray(['cwe' => 470, 'severity' => 'high', 'probability' => 80, 'url' => 'https://cwe.mitre.org/data/definitions/470.html'])
        ->and($findings[0]->getMetadata()['fingerprint'])->not->toBe($findings[1]->getMetadata()['fingerprint'])
        ->and($remaining)->toHaveCount(1)
        ->and($remaining[0]->getMetadata()['fingerprint'])->toBe($findings[1]->getMetadata()['fingerprint']);
});

it('recognises fixed method maps and follows resolved method arguments', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/method-maps-and-flow.php'], $expected);
})->with(function (): array {
    $class = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $method = 'CWE-470: Request input selects an object method to call. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$class, 11], [$class, 16], [$class, 21], [$method, 41], [$method, 43], [$method, 46], [$class, 51], [$method, 61], [$method, 63], [$method, 79], [$class, 83]];

    return ['PHP' => [false, $expected], 'Laravel' => [true, $expected]];
});

it('checks literal method map entries and fallbacks', function (string $code, bool $isMap, bool $isLookup): void {
    $expression = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    expect(FixedMethodMap::isFixedMap($expression))->toBe($isMap)
        ->and(FixedMethodMap::lookup($expression) !== null)->toBe($isLookup);
})->with([
    ['["one" => "run", 2 => "other"]', true, false],
    ['[]', false, false],
    ['["one" => $_GET["method"]]', false, false],
    ['[$key => "run"]', false, false],
    ['[...$values]', false, false],
    ['[&$method]', false, false],
    ['$map[$key] ?? "run"', false, true],
    ['$map[] ?? "run"', false, false],
    ['$map[$key] ?? $fallback', false, false],
    ['$map[$key]', false, false],
    ['$map ?? "run"', false, false],
]);

it('rejects referenced or unpacked literal method values', function (): void {
    $literal = new Node\Scalar\String_('run');
    expect(FixedMethodMap::isFixedMap(new Node\Expr\Array_([new Node\ArrayItem($literal, byRef: true)])))->toBeFalse()
        ->and(FixedMethodMap::isFixedMap(new Node\Expr\Array_([new Node\ArrayItem($literal, unpack: true)])))->toBeFalse();
});

it('resolves only finite dynamic method targets', function (string $code, \PHPStan\Type\Type $methodType, \PHPStan\Type\Type $receiverType, array $expected): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Node\Expr $expression): \PHPStan\Type\Type => $expression === $call->name ? $methodType : $receiverType);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    expect(DynamicMethodTargets::resolve($call, $scope))->toBe($expected);
})->with([
    'one object method' => ['$object->$method()', new ConstantStringType('run'), new ObjectType('Example'), [['target' => 'Example::run', 'requireFixed' => true]]],
    'nullsafe method' => ['$object?->$method()', new ConstantStringType('run'), new ObjectType('Example'), [['target' => 'Example::run', 'requireFixed' => true]]],
    'finite method union' => ['$object->$method()', new UnionType([new ConstantStringType('run'), new ConstantStringType('other')]), new ObjectType('Example'), [['target' => 'Example::run', 'requireFixed' => true], ['target' => 'Example::other', 'requireFixed' => true]]],
    'unknown method' => ['$object->$method()', new MixedType(), new ObjectType('Example'), []],
    'non-string method' => ['$object->$method()', new ConstantIntegerType(1), new ObjectType('Example'), []],
    'mixed constant types' => ['$object->$method()', new UnionType([new ConstantStringType('run'), new ConstantIntegerType(1)]), new ObjectType('Example'), []],
    'nonconstant union' => ['$object->$method()', new UnionType([new ConstantStringType('run'), new IntegerType()]), new ObjectType('Example'), []],
    'benevolent mixed constants' => ['$object->$method()', new BenevolentUnionType([new ConstantStringType('run'), new ConstantIntegerType(1)]), new ObjectType('Example'), []],
    'benevolent partial constants' => ['$object->$method()', new BenevolentUnionType([new ConstantStringType('run'), new IntegerType()]), new ObjectType('Example'), []],
    'unknown receiver' => ['$object->$method()', new ConstantStringType('run'), new MixedType(), []],
    'multiple receiver classes' => ['$object->$method()', new ConstantStringType('run'), new UnionType([new ObjectType('One'), new ObjectType('Two')]), []],
    'static method' => ['Example::$method()', new ConstantStringType('run'), new MixedType(), [['target' => 'Example::run', 'requireFixed' => false]]],
    'self method' => ['self::$method()', new ConstantStringType('run'), new MixedType(), [['target' => 'self::run', 'requireFixed' => true]]],
    'uppercase self' => ['SELF::$method()', new ConstantStringType('run'), new MixedType(), [['target' => 'SELF::run', 'requireFixed' => true]]],
    'late static binding' => ['static::$method()', new ConstantStringType('run'), new MixedType(), []],
    'uppercase static' => ['STATIC::$method()', new ConstantStringType('run'), new MixedType(), []],
    'dynamic class' => ['$class::run()', new MixedType(), new ConstantStringType('Example'), [['target' => 'Example::run', 'requireFixed' => false]]],
    'unknown class' => ['$class::run()', new MixedType(), new MixedType(), []],
    'multiple classes' => ['$class::run()', new MixedType(), new UnionType([new ConstantStringType('One'), new ConstantStringType('Two')]), []],
    'many methods' => ['$object->$method()', new UnionType(array_map(static fn (int $index): ConstantStringType => new ConstantStringType('method' . $index), range(1, 17))), new ObjectType('Example'), []],
    'sixteen methods' => ['$object->$method()', new UnionType(array_map(static fn (int $index): ConstantStringType => new ConstantStringType('method' . $index), range(1, 16))), new ObjectType('Example'), array_map(static fn (int $index): array => ['target' => 'Example::method' . $index, 'requireFixed' => true], range(1, 16))],
]);

it('does not inspect the receiver for an unknown method name', function (): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php $object->$method();')[0]->expr;
    $scope = $this->createMock(Scope::class);
    $scope->expects($this->once())->method('getType')->with($call->name)->willReturn(new MixedType());
    expect(DynamicMethodTargets::resolve($call, $scope))->toBe([]);
});

it('uses the declaring method and class for a resolved dynamic call', function (): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php $object->$method();')[0]->expr;
    $method = $this->createStub(ExtendedMethodReflection::class);
    $method->method('getDeclaringClass')->willReturn($this->getContainer()->getByType(ReflectionProvider::class)->getClass(stdClass::class));
    $method->method('getName')->willReturn('actual');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Node\Expr $expression): \PHPStan\Type\Type => $expression === $call->name ? new ConstantStringType('alias') : new ObjectType('Example'));
    $scope->method('getMethodReflection')->willReturn($method);
    expect(DynamicMethodTargets::resolve($call, $scope))->toBe([['target' => 'stdClass::actual', 'requireFixed' => true]]);
});

it('does not mark non-variable method maps as verified local maps', function (): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php $object->{($map = ["run"])[$_GET["key"]] ?? "run"}();')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $event = $this->makeCollector()->processNode($node, $scope);
    expect($event['sinks'][0])->not->toHaveKey('methodMapOffset')
        ->and($event['sinks'][0])->not->toHaveKey('methodMapSafe');
});

it('records resolved method calls with their target sinks and arguments', function (): void {
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php $object->$method($_GET["class"]);')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Node\Expr $expression): \PHPStan\Type\Type => $expression === $node->name ? new ConstantStringType('run') : new ObjectType('Example'));
    $offset = $node->getStartTokenPos();
    expect($this->makeCollector()->processNode($node, $scope))->toBe([
        'kind' => 'sinks',
        'sinks' => [[
            'kind' => 'sink', 'scope' => '::file', 'offset' => $offset, 'startOffset' => $offset, 'line' => 1,
            'expression' => '$method', 'request' => false, 'variables' => ['method'],
            'pattern' => 'object-method', 'targetIdentity' => '$object->{$method}()',
        ]],
        'calls' => [[
            'kind' => 'namedCall', 'scope' => '::file', 'offset' => $offset,
            'target' => 'Example::run', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET["class"]', 'request' => true, 'variables' => []]],
            'requireFixed' => true,
        ]],
    ]);
});

it('keeps dynamic calls separate from fixed calls and first-class callables', function (string $code, ?string $pattern): void {
    $call = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $event = $this->makeCollector()->processNode($call, $scope);
    expect($event['sinks'][0]['pattern'] ?? null)->toBe($pattern);
})->with([
    ['$object->$method()', 'object-method'],
    ['Example::$method()', 'static-method'],
    ['$class::run()', 'static-class'],
    ['$object->$method(...)', null],
    ['$class::run(...)', null],
    ['$object->run(...)', null],
    ['Example::run(...)', null],
]);

it('reports dynamic method and static class targets', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/method-targets.php'], $expected);
})->with(function (): array {
    $object = 'CWE-470: Request input selects an object method to call. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $method = 'CWE-470: Request input selects a static method to call. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $class = 'CWE-470: Request input selects a class for a static method call. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$object, 11], [$object, 12], [$object, 13], [$class, 20], [$class, 21], [$method, 21], [$method, 22], [$object, 32], [$object, 40],
        [$object, 54], [$class, 60], [$method, 61], [$class, 67], [$method, 67], [$method, 73], [$method, 76], [$class, 78]];

    return ['PHP' => [false, $expected], 'Laravel' => [true, [...$expected, [$object, 18], [$class, 57], [$method, 58]]]];
});

it('selects dynamic method targets without call arguments', function (string $code, array $expected): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';');
    $targets = DynamicMethodCallPattern::identify($nodes[0]->expr)['targets'] ?? [];
    expect(array_keys($targets))->toBe($expected);
})->with([
    ['($object)->$method($argument)', ['object-method']],
    ['$object?->$method()', ['object-method']],
    ['$object->fixed($argument)', []],
    ['$object->$method(...)', []],
    ['$class::fixed()', ['static-class']],
    ['Fixed::$method()', ['static-method']],
    ['$class::$method()', ['static-class', 'static-method']],
    ['Fixed::fixed()', []],
    ['$class::$method(...)', []],
    ['$value', []],
]);

it('records independent method target sinks and call identity', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php $class::$method($_GET["argument"]);');
    $node = $nodes[0]->expr;
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $event = $this->makeCollector()->processNode($node, $scope);
    $base = ['kind' => 'sink', 'scope' => '::file', 'offset' => $node->getStartTokenPos(),
        'startOffset' => $node->getStartTokenPos(), 'line' => 1];
    expect($event)->toBe(['kind' => 'sinks', 'sinks' => [
        [...$base, 'expression' => '$class', 'request' => false, 'variables' => ['class'], 'pattern' => 'static-class', 'targetIdentity' => '$class::$method()'],
        [...$base, 'expression' => '$method', 'request' => false, 'variables' => ['method'], 'pattern' => 'static-method', 'targetIdentity' => '$class::$method()'],
    ]]);
});

it('keeps method fingerprints specific to the target and source', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/method-targets.php';
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $rule = new Cwe470Rule();
    $analyse = static function (string $code) use ($file, $collector, $scope, $rule): array {
        $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

        return $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$collector->processNode($node, $scope)]]], false), $scope);
    };
    $first = $analyse('$_GET["class"]::{$_POST["method"]}($_GET["argument"])');
    $argumentsChanged = $analyse('$_GET["class"]::{$_POST["method"]}("safe")');
    $targetChanged = $analyse('$_GET["class"]::{$_POST["other"]}("safe")');
    expect($first)->toHaveCount(2)
        ->and($first[0]->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($first[0]->getMetadata())->toMatchArray(['cwe' => 470, 'severity' => 'high', 'probability' => 80, 'url' => 'https://cwe.mitre.org/data/definitions/470.html'])
        ->and($first[0]->getMetadata()['fingerprint'])->not->toBe($first[1]->getMetadata()['fingerprint'])
        ->and($first[0]->getMetadata()['fingerprint'])->toBe($argumentsChanged[0]->getMetadata()['fingerprint'])
        ->and($first[1]->getMetadata()['fingerprint'])->toBe($argumentsChanged[1]->getMetadata()['fingerprint'])
        ->and($first[0]->getMetadata()['fingerprint'])->not->toBe($targetChanged[0]->getMetadata()['fingerprint'])
        ->and($first[1]->getMetadata()['fingerprint'])->not->toBe($targetChanged[1]->getMetadata()['fingerprint']);
});

it('matches a method target fingerprint ignore annotation independently', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/method-targets.php';
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php $_GET["class"]::{$_POST["method"]}();')[0]->expr;
    $event = $collector->processNode($node, $scope);
    $rule = new Cwe470Rule();
    $findings = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$event]]], false), $scope);
    $offset = $node->getStartTokenPos();
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 1, 'startOffset' => $offset,
        'endOffset' => $offset + 1, 'startLine' => 1, 'endLine' => 1,
        'fingerprint' => $findings[0]->getMetadata()['fingerprint'], 'reason' => 'Approved class'];
    $remaining = $rule->processNode(new CollectedDataNode([$file => [
        Cwe470Collector::class => [$event], CweIgnoreCollector::class => [[$annotation]],
    ]], false), $scope);

    expect($findings)->toHaveCount(2)
        ->and($findings[0]->getTip())->toContain('phpstanCwe.cwe470.' . $annotation['fingerprint'])
        ->and($remaining)->toHaveCount(1)
        ->and($remaining[0]->getMetadata()['fingerprint'])->toBe($findings[1]->getMetadata()['fingerprint']);
});

it('reports reflection property and parameter class lookups', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class for reflection. This lookup may trigger autoloading. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/reflection-lookup.php'], array_map(static fn (int $line): array => [$message, $line], $lines));
})->with([
    'PHP' => [false, [12, 13, 14, 15, 31, 38]],
    'Laravel' => [true, [12, 13, 14, 15, 16, 17, 31, 38]],
]);

it('reports class lookups that may trigger autoloading', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/class-lookup.php'], $expected);
})->with(function (): array {
    $reflection = 'CWE-470: Request input selects a class for reflection. This lookup may trigger autoloading. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $autoload = 'CWE-470: Request input selects a class for lookup. This lookup may trigger autoloading. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$reflection, 12], [$reflection, 13], [$autoload, 17], [$autoload, 18], [$autoload, 20], [$autoload, 22], [$autoload, 23], [$autoload, 25], [$autoload, 39]];

    return ['PHP' => [false, $expected], 'Laravel' => [true, [...$expected, [$autoload, 27]]]];
});

it('selects only supported class lookup arguments', function (string $code, ?string $expected, bool $option = true): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';');
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturn(new ConstantBooleanType($option));
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): ?string => $name->toString() === 'unknown' ? null : $name->toString());
    $lookup = ClassLookupPattern::identify($nodes[0]->expr, $scope, $provider);
    expect($lookup === null ? null : [$lookup['pattern'], $lookup['target']->name])->toBe($expected === null ? null : [$expected, 'target']);
})->with([
    'class' => ['new ReflectionClass($target)', 'reflection-lookup'],
    'method' => ['new ReflectionMethod(objectOrMethod: $target, method: "run")', 'reflection-lookup'],
    'method class created dynamically' => ['new ReflectionMethod(new $target(), "run")', 'reflection-lookup'],
    'method fixed object' => ['new ReflectionMethod(new Example($target), "run")', null],
    'property class' => ['new ReflectionProperty($target, "name")', 'reflection-lookup'],
    'property named class' => ['new ReflectionProperty(property: "name", class: $target)', 'reflection-lookup'],
    'property fixed object' => ['new ReflectionProperty(new Example($target), "name")', null],
    'parameter array' => ['new ReflectionParameter([$target, "run"], 0)', 'reflection-lookup'],
    'parameter named reverse keys' => ['new ReflectionParameter(param: 0, function: [1 => "run", 0 => $target])', 'reflection-lookup'],
    'parameter explicit keys' => ['new ReflectionParameter([0 => $target, 1 => "run"], 0)', 'reflection-lookup'],
    'parameter dynamic object' => ['new ReflectionParameter([new $target(), "run"], 0)', 'reflection-lookup'],
    'parameter fixed object' => ['new ReflectionParameter([new Example($target), "run"], 0)', null],
    'parameter function' => ['new ReflectionParameter($target, 0)', null],
    'parameter missing class' => ['new ReflectionParameter([1 => $target], 0)', null],
    'parameter missing method' => ['new ReflectionParameter([$target], 0)', null],
    'parameter empty array' => ['new ReflectionParameter([], 0)', null],
    'parameter extra item' => ['new ReflectionParameter([$target, "run", "extra"], 0)', null],
    'parameter duplicate key' => ['new ReflectionParameter([0 => $target, 0 => "other", 1 => "run"], 0)', null],
    'parameter string key' => ['new ReflectionParameter(["class" => $target, "run"], 0)', null],
    'parameter dynamic key' => ['new ReflectionParameter([$key => $target, "run"], 0)', null],
    'parameter unpacked array' => ['new ReflectionParameter([...$target, "run"], 0)', null],
    'parameter reference' => ['new ReflectionParameter([&$target, "run"], 0)', null],
    'parameter constructor unpacked' => ['new ReflectionParameter(...$target)', null],
    'other constructor' => ['new Other($target)', null],
    'dynamic constructor' => ['new $target()', null],
    'class lookup' => ['class_exists($target)', 'autoload'],
    'case insensitive' => ['CLASS_EXISTS($target)', 'autoload'],
    'interface lookup' => ['interface_exists(interface: $target)', 'autoload'],
    'trait lookup' => ['trait_exists($target)', 'autoload'],
    'trait named target' => ['trait_exists(trait: $target, autoload: true)', 'autoload'],
    'trait autoload disabled' => ['trait_exists($target, false)', null, false],
    'enum lookup' => ['enum_exists($target)', 'autoload'],
    'enum named target' => ['enum_exists(enum: $target, autoload: true)', 'autoload'],
    'enum autoload disabled' => ['enum_exists($target, false)', null, false],
    'is a disabled by default' => ['is_a($target, "Base")', null],
    'is a enabled' => ['is_a($target, "Base", allow_string: true)', 'autoload'],
    'is a disabled' => ['is_a($target, "Base", false)', null, false],
    'subclass enabled by default' => ['is_subclass_of($target, "Base")', 'autoload'],
    'subclass named target' => ['is_subclass_of(object_or_class: $target, class: "Base", allow_string: true)', 'autoload'],
    'subclass enabled positional' => ['is_subclass_of($target, "Base", true)', 'autoload'],
    'subclass disabled' => ['is_subclass_of($target, "Base", false)', null, false],
    'class lookup disabled' => ['class_exists($target, false)', null, false],
    'class lookup enabled' => ['class_exists(autoload: true, class: $target)', 'autoload'],
    'lookup dynamic new' => ['class_exists(new $target())', 'autoload'],
    'lookup fixed new' => ['class_exists(new Example($target))', null],
    'missing target' => ['class_exists(autoload: true)', null],
    'unpacked' => ['class_exists(...$target)', null],
    'unknown named argument' => ['class_exists(other: $target)', null],
    'unknown option' => ['class_exists($target, other: true)', null],
    'extra argument' => ['class_exists($target, true, true)', null],
    'duplicate argument' => ['class_exists($target, class: $target)', null],
    'positional after named' => ['class_exists(autoload: true, $target)', null],
    'positional after two named' => ['is_a(object_or_class: $target, class: "Base", true)', null],
    'shadowed function' => ['Other\class_exists($target)', null],
    'unknown function' => ['unknown($target)', null],
    'dynamic function' => ['$target()', null],
    'first-class callable' => ['class_exists(...)', null],
    'other expression' => ['$target', null],
]);

it('records class lookup sink and call fields together', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php class_exists($_GET["class"]);');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));
    expect($event['targetSink'])->toBe([
        'kind' => 'sink', 'scope' => '::file',
        'offset' => $nodes[0]->expr->getStartTokenPos(), 'startOffset' => $nodes[0]->expr->getStartTokenPos(), 'line' => 1,
        'expression' => '$_GET["class"]', 'request' => true, 'variables' => [], 'pattern' => 'autoload',
    ])->and($event['kind'])->toBe('namedCall');
});

it('reports request input that selects reflection invocation targets', function (bool $laravel, array $expected): void {
    $this->checkLaravelInput = $laravel;
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/reflection.php'], $expected);
})->with(function (): array {
    $class = 'CWE-470: Request input selects a class through reflection. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $function = 'CWE-470: Request input selects a function through reflection. Select a function from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $method = 'CWE-470: Request input selects a method through reflection. Select a method from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $lookup = 'CWE-470: Request input selects a class for reflection. This lookup may trigger autoloading. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $expected = [[$class, 14], [$class, 15], [$class, 16], [$class, 19], [$function, 22], [$function, 23], [$method, 28], [$method, 30], [$function, 42], [$class, 62],
        [$class, 89], [$function, 90], [$method, 91], [$method, 92], [$method, 93], [$function, 94], [$method, 95],
        ['CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html', 93],
        ...array_map(static fn (int $line): array => [$lookup, $line], [12, 19, 27, 50, 61, 89, 92, 93])];

    return ['PHP' => [false, $expected], 'Laravel' => [true, [...$expected, [$class, 35], [$lookup, 34]]]];
});

it('selects only supported built-in reflection invocation methods', function (Node $node, \PHPStan\Type\Type $type, ?string $expected): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn($type);
    expect(ReflectionInvocationPattern::identify($node, $scope))->toBe($expected);
})->with([
    'class' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'NewInstance'), new ObjectType(ReflectionClass::class), 'reflection-class'],
    'function' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invokeArgs'), new ObjectType(ReflectionFunction::class), 'reflection-function'],
    'method' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invoke'), new ObjectType(ReflectionMethod::class), 'reflection-method'],
    'unrelated' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invoke'), new ObjectType(stdClass::class), null],
    'wrong method' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'getName'), new ObjectType(ReflectionClass::class), null],
    'unknown receiver' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invoke'), new MixedType(), null],
    'nullable receiver' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invoke'), new UnionType([new ObjectType(ReflectionFunction::class), new NullType()]), null],
    'multiple receiver classes' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'invoke'), new UnionType([new ObjectType(ReflectionFunction::class), new ObjectType(ReflectionMethod::class)]), null],
    'dynamic method' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), new Node\Expr\Variable('name')), new ObjectType(ReflectionClass::class), null],
    'first-class callable' => [new Node\Expr\MethodCall(new Node\Expr\Variable('r'), 'newInstance', [new Node\VariadicPlaceholder()]), new ObjectType(ReflectionClass::class), null],
    'static call' => [new Node\Expr\StaticCall(new Node\Name('ReflectionClass'), 'newInstance'), new ObjectType(ReflectionClass::class), null],
]);

it('extracts reflection constructor selectors without treating other arguments as selectors', function (string $code, ?array $expected): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';');
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $result = ReflectionInvocationPattern::constructorTargets($nodes[0]->expr, $scope);
    expect($result === null ? null : [$result['class'], array_map(static fn (Node\Expr $target): string => $target->name, $result['targets'])])->toBe($expected);
})->with([
    'class' => ['new ReflectionClass($class)', ['reflectionclass', ['class']]],
    'function' => ['new ReflectionFunction(function: $function)', ['reflectionfunction', ['function']]],
    'method' => ['new ReflectionMethod(method: $method, objectOrMethod: $class)', ['reflectionmethod', ['method', 'class']]],
    'fixed object' => ['new ReflectionMethod(new Example($argument), $method)', ['reflectionmethod', ['method']]],
    'dynamic object' => ['new ReflectionClass(new $class($argument))', ['reflectionclass', ['class']]],
    'anonymous object' => ['new ReflectionClass(new class($argument) {})', ['reflectionclass', []]],
    'unrelated' => ['new Other($value)', null],
    'unrelated without arguments' => ['new Other()', null],
    'dynamic constructor' => ['new $class($value)', null],
    'non-constructor' => ['$value', null],
    'unpacked' => ['new ReflectionClass(...$values)', null],
    'unknown name' => ['new ReflectionClass(other: $value)', null],
    'extra argument' => ['new ReflectionClass($value, $other)', null],
    'duplicate argument' => ['new ReflectionClass($value, objectOrClass: $other)', null],
]);

it('keeps reflection method selectors even when a selector constructs an object', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php new ReflectionMethod($class, new Example($argument));');
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $result = ReflectionInvocationPattern::constructorTargets($nodes[0]->expr, $scope);
    expect($result['targets'])->toHaveCount(2)
        ->and($result['targets'][1])->toBeInstanceOf(Node\Expr\New_::class);
});

it('records reflection invocation sink fields and distinct selector variables', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new ObjectType(ReflectionMethod::class));
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $node = new Node\Expr\MethodCall(new Node\Expr\Variable('reflection'), 'invoke', [], ['startTokenPos' => 10, 'startLine' => 4]);
    $event = $this->makeCollector()->processNode($node, $scope);
    expect($event['targetSink'])->toBe([
        'kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10, 'line' => 4,
        'expression' => '$reflection', 'request' => false, 'variables' => ['reflection'], 'pattern' => 'reflection-method',
    ]);

    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php $reflection = new ReflectionMethod($a, $a . $b);');
    $assignment = $this->makeCollector()->processNode($nodes[0]->expr, $scope);
    expect($assignment['variables'])->toBe(['a', 'b']);
});

it('reports request input that selects a variable function target', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a function to call. Select a function from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/function-targets.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [9, 16, 19, 27, 39, 47]],
    'Laravel' => [true, [9, 16, 19, 21, 27, 38, 39, 47]],
]);

it('selects only variable function invocation targets', function (): void {
    $variable = new Node\Expr\Variable('function');
    $call = new Node\Expr\FuncCall($variable);
    $creation = new Node\Expr\FuncCall($variable, [new Node\VariadicPlaceholder()]);
    $closure = new Node\Expr\Closure();
    $arrow = new Node\Expr\ArrowFunction(['expr' => new Node\Scalar\String_('value')]);

    expect(VariableFunctionCallPattern::target($call))->toBe($variable)
        ->and(VariableFunctionCallPattern::target($creation))->toBeNull()
        ->and(VariableFunctionCallPattern::target(new Node\Expr\FuncCall(new Node\Name('strlen'))))->toBeNull()
        ->and(VariableFunctionCallPattern::target(new Node\Expr\FuncCall($closure)))->toBeNull()
        ->and(VariableFunctionCallPattern::target(new Node\Expr\FuncCall($arrow)))->toBeNull()
        ->and(VariableFunctionCallPattern::target($variable))->toBeNull();
});

it('records a variable call and its target separately from arguments', function (): void {
    $node = new Node\Expr\FuncCall(new Node\Expr\Variable('target'), [
        new Node\Arg(new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('_GET'), new Node\Scalar\String_('argument'))),
    ], ['startTokenPos' => 10, 'startLine' => 4]);
    $event = $this->makeCollector()->processNode($node, $this->createStub(Scope::class));

    expect($event)->toBe([
        'kind' => 'variableCall', 'scope' => '::file', 'offset' => 10, 'variable' => 'target',
        'arguments' => [['name' => null, 'expression' => '$_GET[\'argument\']', 'request' => true, 'variables' => []]],
        'targetSink' => ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
            'line' => 4, 'expression' => '$target', 'request' => false, 'variables' => ['target'], 'pattern' => 'function'],
    ]);
});

it('recognises fixed class maps without accepting mutable maps', function (bool $laravel): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/fixed-maps.php'], [
        [$message, 16], [$message, 20], [$message, 24], [$message, 30],
    ]);
})->with([false, true]);

it('skips null collected events when checking fixed maps', function (): void {
    $events = [null, ['kind' => 'sink', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'line' => 2, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([__DIR__ . '/../fixtures/CWE-470/fixed-maps.php' => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );

    expect($errors)->toHaveCount(1)->and($errors[0]->getLine())->toBe(2);
});

it('does not mark a non-variable map lookup as a verified local map', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php $class = ($first . $second)[$key] ?? A::class;');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));

    expect($event)->not->toHaveKey('fixedMapOffset');
});

it('selects only dynamic class instantiation targets', function (): void {
    $pattern = new ClassInstantiationPattern();
    $variable = new Node\Expr\Variable('class');
    expect($pattern->target(new Node\Expr\New_($variable)))->toBe($variable)
        ->and($pattern->target(new Node\Expr\New_(new Node\Name('KnownClass'))))->toBeNull()
        ->and($pattern->target(new Node\Expr\Variable('class')))->toBeNull();
});

it('records class targets and local assignment events', function (): void {
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $scope->method('getFunctionName')->willReturn(null);
    $variable = new Node\Expr\Variable('class');
    $assignment = new Node\Expr\Assign(
        $variable,
        new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('_GET'), new Node\Scalar\String_('class')),
        ['startTokenPos' => 3, 'endTokenPos' => 8],
    );
    $sink = new Node\Expr\New_($variable, [], ['startTokenPos' => 10, 'startLine' => 4]);
    expect($collector->processNode($assignment, $scope))->toBe([
        'kind' => 'assignment', 'scope' => '::file', 'offset' => 8, 'startOffset' => 3,
        'variable' => 'class', 'expression' => '$class = $_GET[\'class\']', 'request' => true, 'variables' => [],
    ])->and($collector->processNode($sink, $scope))->toBe([
        'kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$class', 'request' => false, 'variables' => ['class'],
    ])->and($collector->processNode(new Node\Expr\Variable('other'), $scope))->toBeNull();
});

it('records all class name dependencies in conditional results', function (string $expression): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $variables = [];
    $request = RequestInput::inClassName(
        $nodes[0]->expr,
        $scope,
        $this->getContainer()->getByType(ReflectionProvider::class),
        static function (string $name) use (&$variables): bool {
            $variables[] = $name;

            return false;
        },
    );

    expect($request)->toBeTrue()->and($variables)->toBe(['other']);
})->with([
    'ternary' => '$choice ? $_GET["class"] : $other',
    'short ternary' => '$_GET["class"] ?: $other',
    'match' => 'match ($choice) { 1 => $_GET["class"], default => $other }',
]);

it('records by-value and reference captures for a closure', function (): void {
    $closure = new Node\Expr\Closure([
        'uses' => [
            new Node\ClosureUse(new Node\Expr\Variable('copied')),
            new Node\ClosureUse(new Node\Expr\Variable('reference'), true),
        ],
    ], ['startTokenPos' => 3, 'endTokenPos' => 10]);
    $scope = $this->createStub(Scope::class);
    expect($this->makeCollector()->processNode($closure, $scope))->toBe([
        'kind' => 'scope', 'scope' => '::file', 'offset' => 3,
        'endOffset' => 10, 'captures' => ['copied'], 'references' => ['reference'],
    ]);
});

it('records arrow scopes and named method assignment events', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getFunctionName')->willReturn('create');
    $scope->method('getClassReflection')->willReturn($this->getContainer()->getByType(ReflectionProvider::class)->getClass(stdClass::class));
    $collector = $this->makeCollector();
    $arrow = new Node\Expr\ArrowFunction(['expr' => new Node\Expr\Variable('class')], ['startTokenPos' => 3, 'endTokenPos' => 10]);
    $concat = new Node\Expr\AssignOp\Concat(
        new Node\Expr\Variable('class'),
        new Node\Expr\Variable('class'),
        ['startTokenPos' => 11, 'endTokenPos' => 15],
    );

    expect($collector->getNodeType())->toBe(Node::class)
        ->and($collector->processNode($arrow, $scope))->toBe([
            'kind' => 'scope', 'scope' => 'stdClass::create', 'offset' => 3, 'endOffset' => 10, 'captures' => ['class'],
        ])->and($collector->processNode($concat, $scope))->toBe([
            'kind' => 'assignment', 'scope' => 'stdClass::create', 'offset' => 15, 'startOffset' => 11,
            'variable' => 'class', 'expression' => '$class .= $class', 'request' => false, 'variables' => ['class'],
        ]);
});

it('does not map unsupported direct-call arguments', function (string $expression): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));
    expect($event['kind'])->toBe('call')->and($event['arguments'])->toBe([]);
})->with([
    'unpacked' => '(fn ($class) => new $class)(...$values)',
    'reference' => '(fn (&$class) => new $class)($_GET["class"])',
    'variadic' => '(fn (...$classes) => $classes)($_GET["class"])',
    'unknown named parameter' => '(fn ($class) => new $class)(other: $_GET["class"])',
    'excess arguments' => '(fn ($class) => new $class)(1, 2)',
    'duplicate parameter' => '(fn ($class) => new $class)(1, class: 2)',
    'dynamic array key' => '(fn ($class) => new $class)(...[$key => $_GET["class"]])',
    'numeric string key' => '(fn ($class) => new $class)(...["0" => $_GET["class"]])',
    'nested unpacking' => '(fn ($class) => new $class)(...[...$values])',
    'duplicate keys' => '(fn ($class) => new $class)(...[0 => $_GET["class"], 0 => "Safe"])',
    'reference array value' => '(fn ($class) => new $class)(...[&$class])',
    'positional after named' => '(fn ($a, $b) => null)(...["a" => $first, 0 => $second])',
    'maximum integer key' => '(fn ($class) => new $class)(...[9223372036854775807 => $class])',
    'implicit key overflow' => '(fn ($a, $b) => null)(...[9223372036854775806 => $first, $second])',
    'implicit then duplicate explicit key' => '(fn ($a, $b) => null)(...[$first, 0 => $second])',
    'implicit second duplicate key' => '(fn ($a, $b, $c) => null)(...[$first, $second, 1 => $third])',
    'implicit after explicit duplicate' => '(fn ($a, $b, $c) => null)(...[3 => $first, $second, 4 => $third])',
    'implicit key after earlier maximum' => '(fn ($a, $b, $c, $d) => null)(...[3 => $first, 0 => $second, $third, 4 => $fourth])',
]);

it('maps literal unpacked keys to the correct parameters', function (string $expression, array $expected): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));
    expect(array_column($event['arguments'], 'variable'))->toBe($expected);
})->with([
    'positional' => ['(fn ($a, $b) => null)(...[$first, $second])', ['a', 'b']],
    'integer keys' => ['(fn ($a, $b) => null)(...[10 => $first, 30 => $second])', ['a', 'b']],
    'zero key' => ['(fn ($a) => null)(...[0 => $first])', ['a']],
    'implicit key after explicit key' => ['(fn ($a, $b) => null)(...[3 => $first, $second])', ['a', 'b']],
    'named keys' => ['(fn ($a, $b) => null)(...["b" => $second, "a" => $first])', ['b', 'a']],
    'mixed arguments' => ['(fn ($a, $b, $c) => null)($first, ...[$second], c: $third)', ['a', 'b', 'c']],
    'empty spread' => ['(fn ($a) => null)(...[], $first)', ['a']],
    'duplicate implicit key' => ['(fn ($a) => null)(...[0 => $first, 0 => $second])', []],
]);

it('rejects a negative integer array key in unpacked arguments', function (): void {
    $closure = new Node\Expr\ArrowFunction([
        'params' => [new Node\Param(new Node\Expr\Variable('class'))],
        'expr' => new Node\Expr\Variable('class'),
    ]);
    $array = new Node\Expr\Array_([
        new Node\ArrayItem(new Node\Expr\Variable('value'), new Node\Scalar\Int_(-1)),
    ]);
    $call = new Node\Expr\FuncCall($closure, [new Node\Arg($array, unpack: true)]);

    expect($this->makeCollector()->processNode($call, $this->createStub(Scope::class))['arguments'])->toBe([]);
});

it('does not infer arrow captures from a nested function body', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php fn () => fn ($inner) => $inner;');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));
    expect($event['captures'])->toBe([]);
});

it('records distinct arrow captures and excludes parameters', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php fn ($first) => [$first, $second, $second, $third];');
    $event = $this->makeCollector()->processNode($nodes[0]->expr, $this->createStub(Scope::class));
    expect($event['captures'])->toBe(['second', 'third']);
});

it('does not treat invalid parameter nodes as variable names', function (): void {
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $invalidParameter = new Node\Param(new Node\Expr\Error());
    $arrow = new Node\Expr\ArrowFunction([
        'params' => [$invalidParameter],
        'expr' => new Node\Expr\Variable('class'),
    ]);
    $positionalCall = new Node\Expr\FuncCall($arrow, [new Node\Arg(new Node\Expr\Variable('class'))]);
    $namedCall = new Node\Expr\FuncCall($arrow, [
        new Node\Arg(new Node\Expr\Variable('class'), name: new Node\Identifier('class')),
    ]);
    set_error_handler(static function (int $severity, string $message): never {
        throw new ErrorException($message, 0, $severity);
    });
    try {
        expect($collector->processNode($arrow, $scope)['captures'])->toBe(['class'])
            ->and($collector->processNode($positionalCall, $scope)['arguments'])->toBe([])
            ->and($collector->processNode($namedCall, $scope)['arguments'])->toBe([]);
    } finally {
        restore_error_handler();
    }
});

it('ignores non-variable arrow nodes and follows dynamic variable names', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php fn () => [SOME_CONSTANT, $$name, $name, "fixed"];');
    $scope = $this->createStub(Scope::class);
    set_error_handler(static function (int $severity, string $message): never {
        throw new ErrorException($message, 0, $severity);
    });
    try {
        $event = $this->makeCollector()->processNode($nodes[0]->expr, $scope);
        expect($event['captures'])->toBe(['name']);
    } finally {
        restore_error_handler();
    }
});

it('creates explicit capture events in their destination scope', function (): void {
    $events = [
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 10, 'endOffset' => 50, 'captures' => ['class']],
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 20, 'endOffset' => 40, 'captures' => ['class']],
        ['kind' => 'sink', 'scope' => '::file', 'offset' => 30, 'startOffset' => 30,
            'line' => 7, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        null,
    ];

    expect(Cwe470ClosureFlow::isolate($events))->toBe([
        ['kind' => 'sink', 'scope' => '::file::closure2', 'offset' => 30, 'startOffset' => 30,
            'line' => 7, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'assignment', 'scope' => '::file::closure1', 'sourceScope' => '::file',
            'offset' => 10, 'startOffset' => 10, 'variable' => 'class', 'expression' => '$class',
            'request' => false, 'variables' => ['class']],
        ['kind' => 'assignment', 'scope' => '::file::closure2', 'sourceScope' => '::file::closure1',
            'offset' => 20, 'startOffset' => 20, 'variable' => 'class', 'expression' => '$class',
            'request' => false, 'variables' => ['class']],
    ]);
});

it('creates explicit assignments for direct-call arguments', function (): void {
    $events = [
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 10, 'endOffset' => 20, 'captures' => []],
        ['kind' => 'call', 'scope' => '::file', 'offset' => 10, 'arguments' => [
            ['variable' => 'class', 'expression' => '$input', 'request' => false, 'variables' => ['input']],
        ]],
    ];
    expect(Cwe470ClosureFlow::isolate($events))->toBe([
        ['kind' => 'assignment', 'scope' => '::file::closure1', 'sourceScope' => '::file',
            'offset' => 10, 'startOffset' => 10, 'variable' => 'class', 'expression' => '$input',
            'request' => false, 'variables' => ['input']],
    ]);
});

it('keeps the PHP defaults for request detection and probability', function (): void {
    expect((new ReflectionMethod(Cwe470Collector::class, '__construct'))->getParameters()[2]->getDefaultValue())->toBeFalse()
        ->and((new ReflectionMethod(Cwe470Rule::class, '__construct'))->getParameters()[0]->getDefaultValue())->toBe(0)
        ->and((new ReflectionProperty(Cwe470Rule::class, 'minProbability'))->getValue(new Cwe470Rule()))->toBe(0)
        ->and((new ReflectionMethod(RequestInput::class, 'inClassName'))->getParameters()[4]->getDefaultValue())->toBeFalse();
});

it('does not check Laravel input with the default collector configuration', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('request');
    $scope = $this->createStub(Scope::class);
    $input = new Node\Expr\FuncCall(new Node\Name('request'), [new Node\Arg(new Node\Scalar\String_('class'))]);
    $assignment = new Node\Expr\Assign(new Node\Expr\Variable('class'), $input);
    $collector = new Cwe470Collector($provider, new ClassInstantiationPattern());

    expect($collector->processNode($assignment, $scope)['request'])->toBeFalse()
        ->and(RequestInput::inClassName($input, $scope, $provider))->toBeFalse()
        ->and(RequestInput::inClassName($input, $scope, $provider, null, true))->toBeTrue();
});

it('records each distinct concat dependency and rejects non-variable assignments', function (): void {
    $scope = $this->createStub(Scope::class);
    $collector = $this->makeCollector();
    $parser = (new ParserFactory())->createForHostVersion();
    $nodes = $parser->parse('<?php $class .= $first . $first . $second . $class . $third; $object->field = $_GET["class"]; $array["key"] = $_POST["class"];');
    $event = $collector->processNode($nodes[0]->expr, $scope);

    expect($event['variables'])->toBe(['first', 'second', 'class', 'third'])
        ->and($collector->processNode($nodes[1]->expr, $scope))->toBeNull();
    set_error_handler(static function (int $severity, string $message): never {
        throw new ErrorException($message, 0, $severity);
    });
    try {
        expect($collector->processNode($nodes[2]->expr, $scope))->toBeNull();
    } finally {
        restore_error_handler();
    }
});

it('checks PHP request input and local assignments', function (): void {
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/class-instantiation.php'], [
        [$message, 7], [$message, 10], [$message, 21], [$message, 23],
    ]);
});

it('checks Laravel request input when enabled', function (): void {
    $this->checkLaravelInput = true;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/class-instantiation.php'], [
        [$message, 7], [$message, 10], [$message, 16], [$message, 18], [$message, 21], [$message, 23], [$message, 27],
    ]);
});

it('copies closure captures at declaration and keeps scopes separate', function (): void {
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/closures.php'], [
        [$message, 7], [$message, 9],
    ]);
});

it('tracks arrow captures and arguments to directly invoked closures', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/cross-scope.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [8, 13, 21, 25]],
    'Laravel' => [true, [8, 13, 18, 21, 25]],
]);

it('tracks fixed unpacked arguments for directly invoked closures', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/unpacking.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [9]],
    'Laravel' => [true, [9, 13]],
]);

it('tracks reference captures on directly invoked closures', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/reference-captures.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [9]],
    'Laravel' => [true, [9, 19]],
]);

it('tracks named function arguments at each call', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/named-functions.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [18, 39, 56, 74, 83, 118]],
    'Laravel' => [true, [18, 29, 39, 56, 74, 83, 118]],
]);

it('tracks method and closure variable calls', function (bool $laravel, array $lines): void {
    $this->checkLaravelInput = $laravel;
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse(
        [__DIR__ . '/../fixtures/CWE-470/callable-flow.php'],
        array_map(static fn (int $line): array => [$message, $line], $lines),
    );
})->with([
    'PHP' => [false, [11, 16, 42]],
    'Laravel' => [true, [11, 16, 27, 42, 54]],
]);

it('keeps closure call arguments and captures separate', function (): void {
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callable-captures.php'], [
        [$message, 10], [$message, 19], [$message, 35], [$message, 43], [$message, 52], [$message, 61],
    ]);
});

it('does not follow ambiguous method dispatch or replaced closure variables', function (): void {
    $message = 'CWE-470: Request input selects a class to instantiate. Select a class from a fixed allow-list. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/470.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-470/callable-limits.php'], [
        [$message, 14], [$message, 22], [$message, 39],
    ]);
});

it('rejects methods without a body or a resolvable class', function (): void {
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $classMethod = new Node\Stmt\ClassMethod('create');
    $abstractMethod = new Node\Stmt\ClassMethod('create', ['stmts' => null]);
    $classScope = $this->createStub(Scope::class);
    $classScope->method('getClassReflection')->willReturn($this->getContainer()->getByType(ReflectionProvider::class)->getClass(stdClass::class));

    expect($collector->processNode($classMethod, $scope))->toBeNull()
        ->and($collector->processNode($abstractMethod, $classScope))->toBeNull()
        ->and($collector->processNode(new Node\Expr\StaticCall(new Node\Expr\Variable('class'), 'create'), $scope)['sinks'][0]['pattern'])->toBe('static-class')
        ->and($collector->processNode(new Node\Expr\StaticCall(new Node\Name('static'), 'create'), $scope))->toBeNull()
        ->and($collector->processNode(new Node\Expr\StaticCall(new Node\Name('STATIC'), 'create'), $scope))->toBeNull()
        ->and($collector->processNode(new Node\Expr\MethodCall(new Node\Expr\Variable('object'), 'create'), $scope))->toBeNull();
});

it('records the resolved method declaration and dispatch requirements', function (): void {
    $method = $this->createStub(ExtendedMethodReflection::class);
    $method->method('getDeclaringClass')->willReturn($this->getContainer()->getByType(ReflectionProvider::class)->getClass(DateTime::class));
    $method->method('getName')->willReturn('resolvedMethod');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new ObjectType(stdClass::class));
    $scope->method('resolveName')->willReturn(stdClass::class);
    $scope->method('getMethodReflection')->willReturn($method);
    $collector = $this->makeCollector();

    $objectCall = $collector->processNode(new Node\Expr\MethodCall(new Node\Expr\Variable('object'), 'calledMethod'), $scope);
    $staticCall = $collector->processNode(new Node\Expr\StaticCall(new Node\Name('KnownClass'), 'calledMethod'), $scope);
    $selfCall = $collector->processNode(new Node\Expr\StaticCall(new Node\Name('SELF'), 'calledMethod'), $scope);

    expect($objectCall['target'])->toBe('DateTime::resolvedMethod')
        ->and($objectCall['requireFixed'])->toBeTrue()
        ->and($staticCall['requireFixed'])->toBeFalse()
        ->and($selfCall['requireFixed'])->toBeTrue()
        ->and($collector->processNode(new Node\Expr\StaticCall(new Node\Name('STATIC'), 'calledMethod'), $scope))->toBeNull();
});

it('does not record a concatenated closure as a callable assignment', function (): void {
    $concat = new Node\Expr\AssignOp\Concat(
        new Node\Expr\Variable('callback'),
        new Node\Expr\Closure([], ['startTokenPos' => 3]),
    );
    $event = $this->makeCollector()->processNode($concat, $this->createStub(Scope::class));

    expect($event)->not->toHaveKey('callableOffset');
});

it('does not treat other expressions as local closure variables', function (): void {
    $call = new Node\Expr\FuncCall(new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('callbacks'), new Node\Scalar\String_('key')));

    expect($this->makeCollector()->processNode($call, $this->createStub(Scope::class)))->toMatchArray([
        'kind' => 'sink', 'pattern' => 'function', 'variables' => ['callbacks'],
    ]);
});

it('marks reference and variadic closure parameters as unsupported', function (): void {
    $closure = new Node\Expr\Closure([
        'params' => [
            new Node\Param(new Node\Expr\Variable('reference'), byRef: true),
            new Node\Param(new Node\Expr\Variable('variadic'), variadic: true),
        ],
    ]);

    expect($this->makeCollector()->processNode($closure, $this->createStub(Scope::class))['parameters'])->toBe([
        ['name' => 'reference', 'supported' => false],
        ['name' => 'variadic', 'supported' => false],
    ]);
});

it('does not expand a call through an unknown variable', function (): void {
    $call = ['kind' => 'variableCall', 'scope' => '::file', 'offset' => 1, 'variable' => 'callback',
        'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]];
    $sink = ['kind' => 'sink', 'scope' => '::file', 'offset' => 2, 'startOffset' => 2,
        'line' => 1, 'expression' => '$class', 'request' => false, 'variables' => ['class']];
    expect(Cwe470FunctionFlow::expand([$call]))->toBe([])
        ->and(Cwe470FunctionFlow::expand([$call, $sink]))->toHaveCount(1);
});

it('requires fixed dispatch when a declaration has no dispatch metadata', function (): void {
    $function = ['kind' => 'function', 'scope' => 'Example::create', 'offset' => 1,
        'parameters' => [['name' => 'class', 'supported' => true]]];
    $call = ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 10, 'target' => 'Example::create',
        'fallback' => null, 'requireFixed' => true,
        'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]];

    expect(Cwe470FunctionFlow::expand([$function, $call]))->toBe([]);
});

it('identifies the inner scope at the first token of a short closure', function (): void {
    $scope = ['kind' => 'scope', 'scope' => '::file', 'offset' => 10, 'endOffset' => 12, 'captures' => ['class']];
    $events = Cwe470FunctionFlow::expand([$scope]);

    expect($events[1]['scope'])->toBe('::file::closure1#capture')
        ->and($events[1]['sourceScope'])->toBe('::file::closure1');
});

it('does not include unrelated closure scopes in an invocation', function (): void {
    $events = [
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 10, 'endOffset' => 20, 'captures' => []],
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 40, 'endOffset' => 60, 'captures' => []],
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 21, 'startOffset' => 8,
            'variable' => 'f', 'expression' => '$f = closure', 'request' => false, 'variables' => [], 'callableOffset' => 10],
        ['kind' => 'variableCall', 'scope' => '::file', 'offset' => 30, 'variable' => 'f', 'arguments' => []],
        ['kind' => 'sink', 'scope' => '::file', 'offset' => 50, 'startOffset' => 50,
            'line' => 3, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $sinks = array_values(array_filter(
        Cwe470FunctionFlow::expand($events),
        static fn (array $event): bool => $event['kind'] === 'sink',
    ));

    expect(array_column($sinks, 'scope'))->toBe(['::file::closure2']);
});

it('schedules closure snapshots and call bindings in separate scopes', function (): void {
    $events = [
        ['kind' => 'scope', 'scope' => '::file', 'offset' => 10, 'endOffset' => 20,
            'captures' => ['class'], 'references' => ['ref'],
            'parameters' => [['name' => 'value', 'supported' => true]]],
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 21, 'startOffset' => 8,
            'variable' => 'f', 'expression' => '$f = closure', 'request' => false, 'variables' => [], 'callableOffset' => 10],
        ['kind' => 'sink', 'scope' => '::file', 'offset' => 15, 'startOffset' => 15,
            'line' => 3, 'expression' => '$value', 'request' => false, 'variables' => ['value']],
        ['kind' => 'variableCall', 'scope' => '::file', 'offset' => 30, 'variable' => 'f',
            'arguments' => [['name' => null, 'expression' => '$input', 'request' => false, 'variables' => ['input']]]],
    ];
    expect(Cwe470FunctionFlow::expand($events))->toBe([
        ['kind' => 'assignment', 'scope' => '::file::closure1', 'sourceScope' => '::file',
            'offset' => 0, 'startOffset' => 10, 'variable' => 'class', 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'assignment', 'scope' => '::file::closure1#capture', 'sourceScope' => '::file::closure1',
            'offset' => 1, 'startOffset' => 10, 'variable' => 'class', 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'sink', 'scope' => '::file::closure1', 'offset' => 2, 'startOffset' => 15,
            'line' => 3, 'expression' => '$value', 'request' => false, 'variables' => ['value'], 'reportOffset' => 15, 'reportScope' => '::file::closure1'],
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 3, 'startOffset' => 8,
            'variable' => 'f', 'expression' => '$f = closure', 'request' => false, 'variables' => [], 'callableOffset' => 10],
        ['kind' => 'assignment', 'scope' => '::file::closure1#call1', 'sourceScope' => '::file::closure1#capture',
            'offset' => 4, 'startOffset' => 30, 'variable' => 'class', 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'assignment', 'scope' => '::file::closure1#call1', 'sourceScope' => '::file',
            'offset' => 5, 'startOffset' => 30, 'variable' => 'ref', 'expression' => '$ref', 'request' => false, 'variables' => ['ref']],
        ['kind' => 'assignment', 'scope' => '::file::closure1#call1', 'sourceScope' => '::file',
            'offset' => 6, 'startOffset' => 30, 'variable' => 'value', 'expression' => '$input', 'request' => false, 'variables' => ['input']],
        ['kind' => 'sink', 'scope' => '::file::closure1#call1', 'offset' => 7, 'startOffset' => 15,
            'line' => 3, 'expression' => '$value', 'request' => false, 'variables' => ['value'], 'reportOffset' => 15, 'reportScope' => '::file::closure1'],
    ]);
});

it('records a named call and its request argument', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('Example\\create');
    $scope = $this->createStub(Scope::class);
    $call = new Node\Expr\FuncCall(new Node\Name('create'), [
        new Node\Arg(new Node\Expr\ArrayDimFetch(new Node\Expr\Variable('_GET'), new Node\Scalar\String_('class')), name: new Node\Identifier('class')),
    ], ['startTokenPos' => 12]);
    $collector = new Cwe470Collector($provider, new ClassInstantiationPattern());

    expect($collector->processNode($call, $scope))->toBe([
        'kind' => 'namedCall', 'scope' => '::file', 'offset' => 12,
        'target' => '::Example\\create', 'fallback' => '::Example\\create',
        'arguments' => [[
            'name' => 'class', 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => [],
        ]],
    ]);
});

it('does not record a function with an invalid parameter', function (): void {
    $function = new Node\Stmt\Function_('create', ['params' => [new Node\Param(new Node\Expr\Error())]]);
    expect($this->makeCollector()->processNode($function, $this->createStub(Scope::class)))->toBeNull();
});

it('records named function declarations and unknown unpacking', function (): void {
    $scope = $this->createStub(Scope::class);
    $collector = $this->makeCollector();
    $function = new Node\Stmt\Function_('create', [
        'params' => [
            new Node\Param(new Node\Expr\Variable('class')),
            new Node\Param(new Node\Expr\Variable('reference'), byRef: true),
            new Node\Param(new Node\Expr\Variable('more'), variadic: true),
        ],
    ], ['startTokenPos' => 5]);
    $call = new Node\Expr\FuncCall(new Node\Name('create'), [new Node\Arg(new Node\Expr\Variable('values'), unpack: true)]);

    expect($collector->processNode($function, $scope))->toBe([
        'kind' => 'function', 'scope' => '::create', 'offset' => 5,
        'parameters' => [
            ['name' => 'class', 'supported' => true],
            ['name' => 'reference', 'supported' => false],
            ['name' => 'more', 'supported' => false],
        ],
    ])->and($collector->processNode($call, $scope)['arguments'])->toBeNull();
});

it('ignores null events and uses a resolved fallback target', function (): void {
    $events = [
        null,
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::other\\create', 'fallback' => '::CREATE',
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 11, 'startOffset' => 11,
            'line' => 4, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $expanded = Cwe470FunctionFlow::expand($events);
    expect(array_values(array_filter($expanded, static fn (array $event): bool => $event['kind'] === 'assignment')))->toBe([[
        'kind' => 'assignment', 'scope' => '::create#call1', 'sourceScope' => '::file',
        'offset' => 0, 'startOffset' => 1, 'variable' => 'class',
        'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => [],
    ]]);
});

it('prefers a same-file namespace function to a fallback function', function (): void {
    $events = [
        ['kind' => 'function', 'scope' => '::local\\create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'function', 'scope' => '::create', 'offset' => 20, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::local\\create', 'fallback' => '::create',
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'sink', 'scope' => '::local\\create', 'offset' => 11, 'startOffset' => 11,
            'line' => 11, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 21, 'startOffset' => 21,
            'line' => 21, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([__DIR__ . '/../fixtures/CWE-470/named-functions.php' => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect(array_map(static fn ($error): int => $error->getLine(), $errors))->toBe([11]);
});

it('rejects unsupported named function argument mappings', function (?array $arguments, array $parameters): void {
    $events = [
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => $parameters],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::create', 'fallback' => null, 'arguments' => $arguments],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 11, 'startOffset' => 11,
            'line' => 4, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $expanded = Cwe470FunctionFlow::expand($events);
    expect(array_values(array_filter($expanded, static fn (array $event): bool => $event['kind'] === 'assignment')))->toBe([]);
})->with([
    'unknown spread' => [null, [['name' => 'class', 'supported' => true]]],
    'unknown name' => [[['name' => 'other', 'expression' => '$value', 'request' => false, 'variables' => ['value']]], [['name' => 'class', 'supported' => true]]],
    'too many arguments' => [[['name' => null, 'expression' => '$value', 'request' => false, 'variables' => ['value']]], []],
    'reference parameter' => [[['name' => null, 'expression' => '$value', 'request' => false, 'variables' => ['value']]], [['name' => 'class', 'supported' => false]]],
    'duplicate parameter' => [[
        ['name' => null, 'expression' => '$first', 'request' => false, 'variables' => ['first']],
        ['name' => 'class', 'expression' => '$second', 'request' => false, 'variables' => ['second']],
    ], [['name' => 'class', 'supported' => true]]],
    'positional after named' => [[
        ['name' => 'class', 'expression' => '$first', 'request' => false, 'variables' => ['first']],
        ['name' => null, 'expression' => '$second', 'request' => false, 'variables' => ['second']],
    ], [['name' => 'class', 'supported' => true], ['name' => 'second', 'supported' => true]]],
]);

it('combines named call sources into one fingerprint at the sink', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/named-functions.php';
    $events = [
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 12, 'startOffset' => 12,
            'line' => 17, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 2, 'target' => '::create', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET[\'first\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::create', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_POST[\'second\']', 'request' => true, 'variables' => []]]],
    ];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $first = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false), $scope);
    expect($first)->toHaveCount(1)
        ->and($first[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(470, [
            $file, '::create', '$class', '$_GET[\'first\']', '$_POST[\'second\']',
        ]));
    $events[3]['arguments'][0]['expression'] = '$_POST[\'changed\']';
    $second = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false), $scope);
    expect($second[0]->getMetadata()['fingerprint'])->not->toBe($first[0]->getMetadata()['fingerprint']);
});

it('continues after an unsupported function call', function (): void {
    $events = [
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::create', 'fallback' => null, 'arguments' => null],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 2, 'target' => '::create', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 11, 'startOffset' => 11,
            'line' => 11, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([__DIR__ . '/../fixtures/CWE-470/named-functions.php' => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect(array_map(static fn ($error): int => $error->getLine(), $errors))->toBe([11]);
});

it('does not include other function scopes that share a name prefix', function (): void {
    $events = [
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::create', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'sink', 'scope' => '::createExtra', 'offset' => 21, 'startOffset' => 21,
            'line' => 21, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
    ];
    $expanded = Cwe470FunctionFlow::expand($events);
    expect(array_values(array_filter($expanded, static fn (array $event): bool => $event['kind'] === 'sink')))->toHaveCount(1);
});

it('keeps facts distinct and sorted during local resolution', function (): void {
    $event = [
        'kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'variable' => 'class', 'expression' => '$class = $value', 'request' => false,
        'variables' => ['value', 'value'],
    ];
    expect(invade(new Cwe470Rule())->resolveFacts($event, ['value' => ['ordinary' => ['z', 'a', 'z'], 'method' => ['a']]], true))
        ->toBe(['ordinary' => ['$class = $value', 'a', 'z'], 'method' => ['$class = $value', 'a']]);
});

it('sorts findings by sink position instead of call order', function (): void {
    $events = [
        ['kind' => 'function', 'scope' => '::first', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'function', 'scope' => '::second', 'offset' => 20, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'sink', 'scope' => '::first', 'offset' => 11, 'startOffset' => 11,
            'line' => 11, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'sink', 'scope' => '::second', 'offset' => 21, 'startOffset' => 21,
            'line' => 21, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::second', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
        ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 2, 'target' => '::first', 'fallback' => null,
            'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]],
    ];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([__DIR__ . '/../fixtures/CWE-470/named-functions.php' => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect(array_map(static fn ($error): int => $error->getLine(), $errors))->toBe([11, 21]);
});

it('keeps duplicate call paths out of a finding fingerprint', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/named-functions.php';
    $call = ['kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::create', 'fallback' => null,
        'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]]];
    $events = [
        ['kind' => 'function', 'scope' => '::create', 'offset' => 10, 'parameters' => [['name' => 'class', 'supported' => true]]],
        ['kind' => 'sink', 'scope' => '::create', 'offset' => 11, 'startOffset' => 11,
            'line' => 4, 'expression' => '$class', 'request' => false, 'variables' => ['class']],
        $call,
    ];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $single = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false), $scope);
    $call['offset'] = 2;
    $events[] = $call;
    $repeated = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false), $scope);
    expect($repeated)->toHaveCount(1)
        ->and($repeated[0]->getMetadata()['fingerprint'])->toBe($single[0]->getMetadata()['fingerprint']);
});

it('stops function flow after eight nested calls', function (): void {
    $events = [[
        'kind' => 'namedCall', 'scope' => '::file', 'offset' => 1, 'target' => '::f0', 'fallback' => null,
        'arguments' => [['name' => null, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => []]],
    ]];
    for ($index = 0; $index <= 8; $index++) {
        $scope = '::f' . $index;
        $events[] = ['kind' => 'function', 'scope' => $scope, 'offset' => 10 + $index * 10,
            'parameters' => [['name' => 'class', 'supported' => true]]];
        if ($index < 8) {
            $events[] = ['kind' => 'namedCall', 'scope' => $scope, 'offset' => 11 + $index * 10,
                'target' => '::f' . ($index + 1), 'fallback' => null,
                'arguments' => [['name' => null, 'expression' => '$class', 'request' => false, 'variables' => ['class']]]];
        }
        if ($index >= 7) {
            $events[] = ['kind' => 'sink', 'scope' => $scope, 'offset' => 12 + $index * 10,
                'startOffset' => 12 + $index * 10, 'line' => 100 + $index,
                'expression' => '$class', 'request' => false, 'variables' => ['class']];
        }
    }
    $file = __DIR__ . '/../fixtures/CWE-470/named-functions.php';
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect(array_map(static fn ($error): int => $error->getLine(), $errors))->toBe([107]);
});

it('records only valid reference captures for direct calls without arguments', function (): void {
    $collector = $this->makeCollector();
    $scope = $this->createStub(Scope::class);
    $closure = new Node\Expr\Closure([
        'uses' => [
            new Node\ClosureUse(new Node\Expr\Variable('reference'), true),
            new Node\ClosureUse(new Node\Expr\Variable('copy')),
            new Node\ClosureUse(new Node\Expr\Variable(new Node\Expr\Variable('dynamic')), true),
        ],
    ], ['startTokenPos' => 3]);
    $event = $collector->processNode(new Node\Expr\FuncCall($closure), $scope);
    expect($event['arguments'])->toBe([[
        'variable' => 'reference',
        'expression' => '$reference',
        'request' => false,
        'variables' => ['reference'],
    ]]);

    $eventWithArgument = $collector->processNode(
        new Node\Expr\FuncCall($closure, [new Node\Arg(new Node\Scalar\Int_(1))]),
        $scope,
    );
    expect($eventWithArgument['arguments'])->toBe([]);

    $arrow = new Node\Expr\ArrowFunction([
        'expr' => new Node\Expr\Variable('class'),
    ], ['startTokenPos' => 4]);
    $arrowEvent = $collector->processNode(new Node\Expr\FuncCall($arrow), $scope);
    expect($arrowEvent['arguments'])->toBe([]);
});

it('validates the probability limit', function (int $minimum): void {
    expect(fn () => new Cwe470Rule($minimum))->toThrow(InvalidArgumentException::class);
})->with([-1, 101]);

it('filters findings and retains report metadata', function (): void {
    $events = [[
        'kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => [],
    ]];
    $node = new CollectedDataNode([__DIR__ . '/../fixtures/CWE-470/class-instantiation.php' => [Cwe470Collector::class => $events]], false);
    $scope = $this->createStub(Scope::class);
    $errors = (new Cwe470Rule(80))->processNode($node, $scope);
    expect($errors)->toHaveCount(1)
        ->and($errors[0]->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($errors[0]->getLine())->toBe(4)
        ->and($errors[0]->getMetadata())->toMatchArray([
            'cwe' => 470, 'severity' => 'high', 'probability' => 80,
            'url' => 'https://cwe.mitre.org/data/definitions/470.html',
        ])
        ->and($errors[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(470, [
            __DIR__ . '/../fixtures/CWE-470/class-instantiation.php', '::file', '$_GET[\'class\']', '$_GET[\'class\']',
        ]))
        ->and((new Cwe470Rule(81))->processNode($node, $scope))->toBe([]);
});

it('distinguishes function target fingerprints and matches their ignore annotations', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/function-targets.php';
    $sink = ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$_GET[\'target\']', 'request' => true, 'variables' => [], 'pattern' => 'function'];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $finding = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$sink]]], false), $scope)[0];
    $fingerprint = $finding->getMetadata()['fingerprint'];
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 3, 'startOffset' => 9, 'endOffset' => 11,
        'startLine' => 4, 'endLine' => 4, 'fingerprint' => $fingerprint, 'reason' => 'Approved function'];
    $annotated = new CollectedDataNode([$file => [Cwe470Collector::class => [$sink], CweIgnoreCollector::class => [[$annotation]]]], false);
    $changed = $sink;
    $changed['expression'] = '$_POST[\'target\']';
    $changedNode = new CollectedDataNode([$file => [Cwe470Collector::class => [$changed], CweIgnoreCollector::class => [[$annotation]]]], false);
    $classSink = $sink;
    unset($classSink['pattern']);
    $classFinding = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$classSink]]], false), $scope)[0];
    $changedErrors = $rule->processNode($changedNode, $scope);

    expect($finding->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($finding->getLine())->toBe(4)
        ->and($finding->getMetadata())->toMatchArray(['cwe' => 470, 'severity' => 'high', 'probability' => 80, 'url' => 'https://cwe.mitre.org/data/definitions/470.html'])
        ->and($fingerprint)->toBe(CweFingerprint::make(470, [$file, '::file', 'function', $sink['expression'], $sink['expression']]))
        ->and($fingerprint)->not->toBe($classFinding->getMetadata()['fingerprint'])
        ->and($finding->getTip())->toContain('phpstanCwe.cwe470.' . $fingerprint)
        ->and($rule->processNode($annotated, $scope))->toBe([])
        ->and((new Cwe470Rule(81))->processNode($annotated, $scope))->toBe([])
        ->and(array_map(static fn ($error): string => $error->getIdentifier(), $changedErrors))->toBe(['phpstanCwe.cwe470', 'phpstanCwe.unmatchedAnnotation']);
});

it('uses reflection patterns and sources in fingerprint ignore annotations', function (string $pattern): void {
    $file = __DIR__ . '/../fixtures/CWE-470/reflection.php';
    $assignment = ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'variable' => 'reflection', 'expression' => '$reflection = $_GET[\'target\']', 'request' => true, 'variables' => []];
    $sink = ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$reflection', 'request' => false, 'variables' => ['reflection'], 'pattern' => $pattern];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $finding = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink]]], false), $scope)[0];
    $fingerprint = $finding->getMetadata()['fingerprint'];
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 3, 'startOffset' => 9, 'endOffset' => 11,
        'startLine' => 4, 'endLine' => 4, 'fingerprint' => $fingerprint, 'reason' => 'Approved target'];
    $annotated = new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink], CweIgnoreCollector::class => [[$annotation]]]], false);
    $assignment['expression'] = '$reflection = $_POST[\'target\']';
    $changed = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink], CweIgnoreCollector::class => [[$annotation]]]], false), $scope);

    expect($finding->getIdentifier())->toBe('phpstanCwe.cwe470')
        ->and($finding->getLine())->toBe(4)
        ->and($finding->getMetadata())->toMatchArray(['cwe' => 470, 'severity' => 'high', 'probability' => 80, 'url' => 'https://cwe.mitre.org/data/definitions/470.html'])
        ->and($fingerprint)->toBe(CweFingerprint::make(470, [$file, '::file', $pattern, '$reflection', '$reflection = $_GET[\'target\']']))
        ->and($finding->getTip())->toContain('phpstanCwe.cwe470.' . $fingerprint)
        ->and($rule->processNode($annotated, $scope))->toBe([])
        ->and(array_map(static fn ($error): string => $error->getIdentifier(), $changed))->toBe(['phpstanCwe.cwe470', 'phpstanCwe.unmatchedAnnotation']);
})->with(['reflection-class', 'reflection-function', 'reflection-method', 'reflection-lookup', 'autoload']);

it('keeps lookup and invocation findings separate at one position', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/reflection.php';
    $lookup = ['kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => [], 'pattern' => 'reflection-lookup'];
    $invocation = [...$lookup, 'pattern' => 'reflection-class'];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $findings = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$lookup, $invocation]]], false), $scope);
    $annotation = ['cwe' => 470, 'file' => $file, 'line' => 3, 'startOffset' => 9, 'endOffset' => 11,
        'startLine' => 4, 'endLine' => 4, 'fingerprint' => $findings[0]->getMetadata()['fingerprint'], 'reason' => 'Approved lookup'];
    $remaining = $rule->processNode(new CollectedDataNode([$file => [
        Cwe470Collector::class => [$lookup, $invocation], CweIgnoreCollector::class => [[$annotation]],
    ]], false), $scope);

    expect($findings)->toHaveCount(2)
        ->and($findings[0]->getMetadata()['fingerprint'])->not->toBe($findings[1]->getMetadata()['fingerprint'])
        ->and($remaining)->toHaveCount(1)
        ->and($remaining[0]->getMetadata()['fingerprint'])->toBe($findings[1]->getMetadata()['fingerprint']);
});

it('changes the fingerprint when a tracked assignment changes', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/class-instantiation.php';
    $assignment = [
        'kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
        'variable' => 'class', 'expression' => '$class = $_GET[\'first\']', 'request' => true, 'variables' => [],
    ];
    $sink = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 2, 'startOffset' => 2,
        'line' => 4, 'expression' => '$class', 'request' => false, 'variables' => ['class'],
    ];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $first = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink]]], false), $scope);
    $assignment['expression'] = '$class = $_GET[\'second\']';
    $second = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$assignment, $sink]]], false), $scope);

    expect($first[0]->getMetadata()['fingerprint'])->not->toBe($second[0]->getMetadata()['fingerprint']);
});

it('includes every distinct request source in a stable fingerprint', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/class-instantiation.php';
    $events = [
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
            'variable' => 'value', 'expression' => '$value = $_POST[\'class\']', 'request' => true, 'variables' => []],
        ['kind' => 'sink', 'scope' => '::file', 'offset' => 2, 'startOffset' => 2,
            'line' => 4, 'expression' => '$_GET[\'class\'] . $value . $value', 'request' => true, 'variables' => ['value', 'value']],
    ];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect($errors[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(470, [
        $file, '::file', $events[1]['expression'], $events[1]['expression'], $events[0]['expression'],
    ]));
});

it('sorts source assignments in fingerprints regardless of dependency order', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/class-instantiation.php';
    $events = [
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1,
            'variable' => 'z', 'expression' => '$z = $_GET[\'class\']', 'request' => true, 'variables' => []],
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 2, 'startOffset' => 2,
            'variable' => 'a', 'expression' => '$a = $_POST[\'class\']', 'request' => true, 'variables' => []],
        ['kind' => 'sink', 'scope' => '::file', 'offset' => 3, 'startOffset' => 3,
            'line' => 4, 'expression' => '$z . $a', 'request' => false, 'variables' => ['z', 'a']],
    ];
    $errors = (new Cwe470Rule())->processNode(
        new CollectedDataNode([$file => [Cwe470Collector::class => $events]], false),
        $this->createStub(Scope::class),
    );
    expect($errors[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(470, [
        $file, '::file', '$z . $a', '$a = $_POST[\'class\']', '$z = $_GET[\'class\']',
    ]));
});

it('matches a fingerprint ignore annotation to one finding', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-470/class-instantiation.php';
    $sink = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 10, 'startOffset' => 10,
        'line' => 4, 'expression' => '$_GET[\'class\']', 'request' => true, 'variables' => [],
    ];
    $rule = new Cwe470Rule();
    $scope = $this->createStub(Scope::class);
    $finding = $rule->processNode(new CollectedDataNode([$file => [Cwe470Collector::class => [$sink]]], false), $scope)[0];
    $annotation = [
        'cwe' => 470, 'file' => $file, 'line' => 3, 'startOffset' => 9, 'endOffset' => 11,
        'startLine' => 4, 'endLine' => 4, 'fingerprint' => $finding->getMetadata()['fingerprint'],
        'reason' => 'Approved class',
    ];
    $node = new CollectedDataNode([$file => [
        Cwe470Collector::class => [$sink],
        CweIgnoreCollector::class => [[$annotation]],
    ]], false);

    expect($finding->getTip())->toContain('phpstanCwe.cwe470.' . $annotation['fingerprint'])
        ->and($rule->processNode($node, $scope))->toBe([]);
});
