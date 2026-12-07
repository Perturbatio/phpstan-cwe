<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\RequestInput;
use Perturbatio\PhpstanCwe\Rules\Cwe470\ClassInstantiationPattern;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470ClosureFlow;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470FunctionFlow;
use Perturbatio\PhpstanCwe\Rules\Cwe470\Cwe470Rule;
use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedClassMap;
use Perturbatio\PhpstanCwe\Rules\Cwe470\FixedClassMapCollector;
use PhpParser\Node;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Reflection\ExtendedMethodReflection;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;
use PHPStan\Type\MixedType;
use PHPStan\Type\ObjectType;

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

covers(Cwe470Rule::class, Cwe470Collector::class, Cwe470ClosureFlow::class, Cwe470FunctionFlow::class, ClassInstantiationPattern::class, FixedClassMap::class, FixedClassMapCollector::class, RequestInput::class);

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
        [$message, 14], [$message, 39],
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
        ->and($collector->processNode(new Node\Expr\StaticCall(new Node\Expr\Variable('class'), 'create'), $scope))->toBeNull()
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

    expect($this->makeCollector()->processNode($call, $this->createStub(Scope::class)))->toBeNull();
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
    expect(invade(new Cwe470Rule())->resolveFacts($event, ['value' => ['z', 'a', 'z']], true))
        ->toBe(['$class = $value', 'a', 'z']);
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
