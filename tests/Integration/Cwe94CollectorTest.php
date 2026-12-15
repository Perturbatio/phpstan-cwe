<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe94\Cwe94Collector;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Testing\PHPStanTestCase;
use PHPStan\TrinaryLogic;
use PHPStan\Type\Constant\ConstantStringType;
use PHPStan\Type\MixedType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;

uses(PHPStanTestCase::class);

covers(Cwe94Collector::class);

it('recognises fixed writable stream paths', function (string $code, ?string $path): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $expression = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $facts = invade(new Cwe94Collector($provider))->streamOpenFacts($expression, $scope);

    expect($facts)->toBe($path === null ? [] : ['streamPath' => $path]);
})->with([
    'append' => ["fopen('messages.out', 'a+')", 'messages.out'],
    'named arguments' => ["fopen(mode: 'wb', filename: 'messages.out')", 'messages.out'],
    'read write mode' => ["FOPEN('messages.out', 'rb+')", 'messages.out'],
    'include path and context' => ["fopen('messages.out', 'a', true, \$context)", 'messages.out'],
    'named include path and context' => ["fopen(filename: 'messages.out', mode: 'a', use_include_path: true, context: \$context)", 'messages.out'],
    'read only mode' => ["fopen('messages.out', 'r')", null],
    'unknown mode' => ["fopen('messages.out', \$mode)", null],
    'unknown path' => ["fopen(\$path, 'a')", null],
    'missing mode' => ["fopen('messages.out')", null],
    'unpacked arguments' => ['fopen(...$arguments)', null],
    'other function' => ["other('messages.out', 'a')", null],
    'dynamic function' => ["\$function('messages.out', 'a')", null],
    'first class callable' => ['fopen(...)', null],
    'non-call' => ['$value', null],
]);

it('does not track an fopen result appended to an existing variable', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $expression = (new ParserFactory())->createForHostVersion()->parse('<?php $handle .= fopen("messages.out", "a");')[0]->expr;

    expect((new Cwe94Collector($provider))->processNode($expression, $scope))->not->toHaveKey('streamPath');
});

it('recognises stream writes and closes with local handles', function (string $code, ?string $kind): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new MixedType());
    $expression = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    $event = invade(new Cwe94Collector($provider))->streamEvent($expression, $scope, '::file');

    if ($kind === null) {
        expect($event)->toBeNull();
        return;
    }

    expect($event)->toMatchArray([
        'kind' => 'sink',
        'scope' => '::file',
        'offset' => $expression->getStartTokenPos(),
        'endOffset' => $expression->getEndTokenPos(),
        'line' => 1,
        'expression' => (new PhpParser\PrettyPrinter\Standard())->prettyPrintExpr($expression),
        $kind => 'handle',
    ]);
    if ($kind === 'streamClose') {
        expect($event)->toMatchArray([
            'request' => false, 'constant' => false, 'php' => false, 'blade' => false,
            'variables' => [], 'codeVariables' => [], 'compiledVariables' => [],
        ]);
    }
})->with([
    'write' => ['fwrite($handle, $_GET["value"])', 'stream'],
    'named write' => ['FWRITE(data: $_GET["value"], stream: $handle)', 'stream'],
    'alias' => ['fputs($handle, $_GET["value"])', 'stream'],
    'close' => ['fclose($handle)', 'streamClose'],
    'upper case close' => ['FCLOSE($handle)', 'streamClose'],
    'length argument' => ['fwrite($handle, $_GET["value"], 4)', 'stream'],
    'named length argument' => ['fwrite(stream: $handle, data: $_GET["value"], length: 4)', 'stream'],
    'other function' => ['other($handle, $_GET["value"])', null],
    'missing handle' => ['fwrite()', null],
    'missing data' => ['fwrite($handle)', null],
    'invalid handle' => ['fwrite($object->handle, $_GET["value"])', null],
    'string handle' => ['fwrite("handle", $_GET["value"])', null],
    'dynamic variable' => ['fwrite($$handle, $_GET["value"])', null],
    'unpacked arguments' => ['fwrite(...$arguments)', null],
    'first class callable' => ['fwrite(...)', null],
    'dynamic function' => ['$function($handle)', null],
    'non-call' => ['$handle', null],
]);

it('tracks only possible result variables in conditional expressions', function (string $code, array $variables): void {
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

    expect(invade($collector)->codeVariables($node))->toBe($variables);
})->with([
    'coalesce' => ['$first ?? $second', ['first', 'second']],
    'ternary' => ['$condition ? $first : $second', ['first', 'second']],
    'short ternary' => ['$first ?: $second', ['first', 'second']],
    'nested choice' => ['$condition ? ($first ?? $second) : $third', ['first', 'second', 'third']],
    'other call' => ['trim($first)', []],
]);

it('checks literal code in either result of a conditional expression', function (string $code, bool $blade, bool $php): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

    expect(invade($collector)->hasBladeCode($node, $scope))->toBe($blade)
        ->and(invade($collector)->hasPhpCode($node, $scope))->toBe($php);
})->with([
    'first blade' => ['$condition ? "{{ 1 }}" : $value', true, false],
    'second blade' => ['$value ?? "{{ 1 }}"', true, false],
    'first php' => ['$condition ? "<?php return 1;" : $value', false, true],
    'second php' => ['$value ?? "<?php return 1;"', false, true],
    'condition is not output' => ['"{{ 1 }}" ? $value : $other', false, false],
    'no code' => ['$value ?? $other', false, false],
]);

it('checks Blade echoes outside complete comments and verbatim blocks', function (string $text, bool $hasEcho): void {
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));

    expect(invade($collector)->hasBladeEcho($text))->toBe($hasEcho);
})->with([
    ['{{-- {{ $name }} --}}', false],
    ['{{-- note --}} {{ $name }}', true],
    ['{{ $name }} {{-- note --}}', true],
    ['@verbatim {{ $name }} @endverbatim', false],
    ['@verbatim {{ $name }} @endverbatim {!! $value !!}', true],
    ['{{-- unfinished {{ $name }}', false],
    ['@verbatim {{ $name }}', false],
    ['{{{-- note --}}{ $name }}', false],
    ['@{{ $name }}', false],
]);

it('reports a Blade scan failure when the regular expression exceeds its limit', function (): void {
    $previous = ini_get('pcre.backtrack_limit');
    ini_set('pcre.backtrack_limit', '1');
    try {
        $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));
        expect(fn () => invade($collector)->hasBladeEcho('{{-- content --}}'))
            ->toThrow(RuntimeException::class, 'Cannot scan Blade template text.');
    } finally {
        ini_set('pcre.backtrack_limit', $previous);
    }
});

it('selects only supported native writes and PHP text', function (string $code, bool $isFinding, bool $request, bool $constant): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(
        static fn (Expr $expression) => $expression instanceof Node\Scalar\String_
            ? new ConstantStringType($expression->value)
            : new MixedType(),
    );
    $statements = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code);
    $node = $statements[0]->expr;
    $collector = new Cwe94Collector($provider);
    $event = $collector->processNode($node, $scope);

    expect($collector->getNodeType())->toBe(Node::class);
    if (!$isFinding) {
        expect($event)->toBeNull();
        return;
    }

    expect($event)->toMatchArray([
        'kind' => 'sink',
        'scope' => '::file',
        'offset' => $node->getStartTokenPos(),
        'line' => 1,
        'expression' => (new PhpParser\PrettyPrinter\Standard())->prettyPrintExpr($node),
        'request' => $request,
        'constant' => $constant,
    ]);
})->with([
    'fixed code' => ["file_put_contents('out.php', '<?php return 1;');", true, false, true],
    'request input' => ["file_put_contents('out.php', '<?php echo ' . \$_GET['code']);", true, true, false],
    'dynamic content' => ["file_put_contents('out.php', '<?php echo ' . \$code);", true, false, false],
    'interpolated content' => ['file_put_contents("out.php", "<?php echo $code");', true, false, false],
    'named arguments' => ["file_put_contents(data: '<?= 1 ?>', filename: 'out.php');", true, false, true],
    'flags and context' => ["file_put_contents('out.php', '<?php return 1;', FILE_APPEND, \$context);", true, false, true],
    'case insensitive function' => ["FILE_PUT_CONTENTS('out.php', '<?php return 1;');", true, false, true],
    'interpolation with late PHP tag' => ['file_put_contents("out.php", "$value <?php echo 1;");', true, false, false],
    'interpolation without PHP tag' => ['file_put_contents("out.php", "$value plain text");', true, false, false],
    'empty arguments' => ['file_put_contents();', false, false, false],
    'missing data' => ["file_put_contents('out.php');", false, false, false],
    'other path' => ["file_put_contents('out.txt', '<?php return 1;');", false, false, false],
    'dynamic path' => ["file_put_contents(\$path, '<?php return 1;');", false, false, false],
    'plain text' => ["file_put_contents('out.php', 'plain text');", true, false, true],
    'invalid open tag' => ["file_put_contents('out.php', '<?php-code');", true, false, true],
    'unknown content' => ["file_put_contents('out.php', \$code);", true, false, false],
    'other function' => ["other('out.php', '<?php return 1;');", false, false, false],
    'unpacked arguments' => ["file_put_contents(...\$args);", false, false, false],
    'first class callable' => ['file_put_contents(...);', false, false, false],
    'dynamic function' => ["\$function('out.php', '<?php return 1;');", false, false, false],
]);

it('records closure scope boundaries', function (bool $arrow): void {
    $expression = new Expr\Variable('value');
    $attributes = ['startTokenPos' => 3, 'endTokenPos' => 9];
    $node = $arrow
        ? new Expr\ArrowFunction(['expr' => $expression], $attributes)
        : new Expr\Closure([], $attributes);
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));

    expect($collector->processNode($node, $this->createStub(Scope::class)))->toBe([
        'kind' => 'scope',
        'scope' => '::file',
        'offset' => 3,
        'endOffset' => 9,
    ]);
})->with([true, false]);

it('records the class and method names in scope identities', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getClassReflection')->willReturn(
        $this->getContainer()->getByType(ReflectionProvider::class)->getClass(Cwe94Collector::class),
    );
    $scope->method('getFunctionName')->willReturn('generate');
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));
    $event = $collector->processNode(new Expr\Closure(), $scope);

    expect($event['scope'])->toBe(Cwe94Collector::class . '::generate');
});

it('rejects nodes that are not function calls', function (): void {
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));

    expect($collector->processNode(new Expr\Variable('value'), $this->createStub(Scope::class)))->toBeNull()
        ->and($collector->processNode(new Expr\ConstFetch(new Node\Name('PHP_VERSION')), $this->createStub(Scope::class)))->toBeNull();
});

it('rejects a path when its type also permits unknown values', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('file_put_contents');
    $pathType = $this->createStub(Type::class);
    $pathType->method('getConstantStrings')->willReturn([new ConstantStringType('out.php')]);
    $pathType->method('isConstantValue')->willReturn(TrinaryLogic::createMaybe());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Expr\Variable
        ? $pathType
        : new ConstantStringType('<?php return 1;'));
    $node = (new ParserFactory())->createForHostVersion()->parse("<?php file_put_contents(\$path, '<?php return 1;');")[0]->expr;

    expect((new Cwe94Collector($provider))->processNode($node, $scope))->toBeNull();
});

it('checks the complete constant string before its concatenated parts', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('file_put_contents');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => match (true) {
        $expression instanceof Expr\BinaryOp\Concat => new ConstantStringType('<?php-not-code'),
        $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
        default => new MixedType(),
    });
    $node = (new ParserFactory())->createForHostVersion()->parse("<?php file_put_contents('out.php', '<?php' . '-not-code');")[0]->expr;

    expect((new Cwe94Collector($provider))->processNode($node, $scope)['php'])->toBeFalse();
});

it('checks literal interpolation parts without treating variables as literal template text', function (): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('file_put_contents');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => match (true) {
        $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
        $expression instanceof Expr\Variable => new ConstantStringType('<?php return 1;'),
        default => new MixedType(),
    });
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php file_put_contents("out.php", "$value plain text");')[0]->expr;

    $event = (new Cwe94Collector($provider))->processNode($node, $scope);
    expect($event['php'])->toBeFalse()
        ->and($event['codeVariables'])->toBe(['value']);
});

it('selects only supported Laravel filesystem calls', function (string $code, string $receiverType, bool $enabled, bool $accepted): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => match (true) {
        $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
        $expression instanceof Expr\Variable => new ObjectType($receiverType),
        default => new MixedType(),
    });
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code)[0]->expr;
    $event = (new Cwe94Collector($provider, $enabled))->processNode($node, $scope);

    expect($event !== null)->toBe($accepted);
    if ($accepted) {
        expect($event['kind'])->toBe('sink')
            ->and($event['php'])->toBeTrue()
            ->and($event['constant'])->toBeTrue();
    }
})->with([
    'facade' => ["\\Illuminate\\Support\\Facades\\Storage::put('out.php', '<?php return 1;');", 'stdClass', true, true],
    'named facade arguments' => ["\\Illuminate\\Support\\Facades\\Storage::put(contents: '<?php return 1;', path: 'out.php');", 'stdClass', true, true],
    'upper case method' => ["\\Illuminate\\Support\\Facades\\Storage::PUT('out.php', '<?php return 1;');", 'stdClass', true, true],
    'storage options' => ["\\Illuminate\\Support\\Facades\\Storage::put(path: 'out.php', contents: '<?php return 1;', options: []);", 'stdClass', true, true],
    'filesystem lock' => ["\$disk->put(path: 'out.php', contents: '<?php return 1;', lock: true);", 'Illuminate\\Filesystem\\Filesystem', true, true],
    'filesystem contract' => ["\$disk->put('out.php', '<?php return 1;');", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, true],
    'filesystem adapter' => ["\$disk->put('out.php', '<?php return 1;');", 'Illuminate\\Filesystem\\FilesystemAdapter', true, true],
    'filesystem' => ["\$disk->put('out.php', '<?php return 1;');", 'Illuminate\\Filesystem\\Filesystem', true, true],
    'unrelated receiver' => ["\$disk->put('out.php', '<?php return 1;');", 'stdClass', true, false],
    'unrelated facade' => ["\\App\\Storage::put('out.php', '<?php return 1;');", 'stdClass', true, false],
    'different method' => ["\$disk->get('out.php', '<?php return 1;');", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, false],
    'dynamic method' => ["\$disk->\$method('out.php', '<?php return 1;');", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, false],
    'dynamic facade class' => ["\$class::put('out.php', '<?php return 1;');", 'stdClass', true, false],
    'nullsafe method' => ["\$disk?->put('out.php', '<?php return 1;');", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, false],
    'missing content' => ["\$disk->put('out.php');", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, false],
    'unpacked arguments' => ["\$disk->put(...\$args);", 'Illuminate\\Contracts\\Filesystem\\Filesystem', true, false],
    'first class callable' => ['\\Illuminate\\Support\\Facades\\Storage::put(...);', 'stdClass', true, false],
    'disabled Laravel' => ["\\Illuminate\\Support\\Facades\\Storage::put('out.php', '<?php return 1;');", 'stdClass', false, false],
]);

it('records exact assignment dependencies and concatenation facts', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $provider = $this->createStub(ReflectionProvider::class);
    $collector = new Cwe94Collector($provider);
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php $code = $first . $first . $second; $code .= " suffix";');
    $assignment = $collector->processNode($nodes[0]->expr, $scope);
    $concat = $collector->processNode($nodes[1]->expr, $scope);

    expect(invade($collector)->checkLaravel)->toBeFalse()
        ->and($assignment['variables'])->toBe(['first', 'second'])
        ->and($assignment['codeVariables'])->toBe(['first', 'second'])
        ->and($concat['variables'])->toBe(['code'])
        ->and($concat['codeVariables'])->toBe(['code'])
        ->and($concat['constant'])->toBeFalse();
});

it('does not track assignments to properties or non-expression nodes', function (): void {
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), true);
    $scope = $this->createStub(Scope::class);
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php $object->field = "value"; echo "text";');

    $namedExpression = new class () extends Expr {
        public string $name = 'code';

        public function getType(): string
        {
            return 'NamedExpression';
        }

        public function getSubNodeNames(): array
        {
            return ['name'];
        }
    };

    expect($collector->processNode($nodes[0]->expr, $scope))->toBeNull()
        ->and($collector->processNode($nodes[1], $scope))->toBeNull()
        ->and($collector->processNode(new Expr\Assign($namedExpression, new Node\Scalar\String_('text')), $scope))->toBeNull();
});

it('records complete load events and rejects an unknown load path', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));
    $nodes = (new ParserFactory())->createForHostVersion()->parse("<?php include 'out.php'; include \$path;");
    $include = $nodes[0]->expr;

    expect($collector->processNode($include, $scope))->toBe([
        'kind' => 'sink',
        'scope' => '::file',
        'offset' => $include->getStartTokenPos(),
        'endOffset' => $include->getEndTokenPos(),
        'line' => 1,
        'expression' => "include 'out.php'",
        'request' => false,
        'constant' => false,
        'php' => false,
        'blade' => false,
        'variables' => [],
        'codeVariables' => [],
        'compiledVariables' => [],
        'path' => 'out.php',
        'load' => true,
    ])->and($collector->processNode($nodes[1]->expr, $scope))->toBeNull();
});

it('keeps only a single fully constant load path', function (): void {
    $pathType = $this->createStub(Type::class);
    $pathType->method('getConstantStrings')->willReturn([new ConstantStringType('out.php')]);
    $pathType->method('isConstantValue')->willReturn(TrinaryLogic::createMaybe());
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn($pathType);
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));

    expect(invade($collector)->singlePath(new Expr\Variable('path'), $scope))->toBeNull();
});

it('records only the supported Laravel write dependencies', function (string $content, ?array $expected): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), true);
    $node = (new ParserFactory())->createForHostVersion()->parse("<?php \\Illuminate\\Support\\Facades\\Storage::put('out.php', {$content});")[0]->expr;
    $event = $collector->processNode($node, $scope);

    if ($expected === null) {
        expect($event)->toBeNull();
        return;
    }

    expect($event)->toMatchArray($expected)
        ->and($event)->not->toHaveKey('path');
})->with([
    'plain' => ["'text'", null],
    'local value' => ['$content', ['php' => false, 'codeVariables' => ['content'], 'compiledVariables' => []]],
    'compiled local template' => ['\\Illuminate\\Support\\Facades\\Blade::compileString($template)', ['php' => false, 'codeVariables' => [], 'compiledVariables' => ['template']]],
    'PHP code' => ["'<?php return 1;'", ['php' => true, 'codeVariables' => [], 'compiledVariables' => []]],
]);

it('collects unique Blade template variables from both sides of concatenations', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturn(new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), true);
    $node = (new ParserFactory())->createForHostVersion()->parse(
        '<?php \\Illuminate\\Support\\Facades\\Blade::compileString($first) . \\Illuminate\\Support\\Facades\\Blade::compileString($first) . \\Illuminate\\Support\\Facades\\Blade::compileString($second);',
    )[0]->expr;

    expect(invade($collector)->expressionFacts($node, $scope)['compiledVariables'])->toBe(['first', 'second'])
        ->and(invade(new Cwe94Collector($this->createStub(ReflectionProvider::class)))->bladeCompilationFacts($node, $scope))->toBe([false, []]);
});

it('rejects unsupported Blade calls before reading their arguments', function (string $code): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturn(new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), true);
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

    expect(invade($collector)->bladeCompilationFacts($node, $scope))->toBe([false, []]);
})->with([
    'dynamic method' => '\\Illuminate\\Support\\Facades\\Blade::$method($template)',
    'dynamic class' => '$class::compileString($template)',
    'missing argument' => '\\Illuminate\\Support\\Facades\\Blade::compileString()',
    'unpacked argument' => '\\Illuminate\\Support\\Facades\\Blade::compileString(...$args)',
]);

it('checks complete constant Blade text and does not treat interpolation variables as literal text', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => match (true) {
        $expression instanceof Expr\BinaryOp\Concat => new ConstantStringType('plain text'),
        $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
        $expression instanceof Expr\Variable => new ConstantStringType('{{ 1 }}'),
        default => new MixedType(),
    });
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php "{{ 1 }}" . "text"; "$value plain text";');
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), true);

    expect(invade($collector)->hasBladeCode($nodes[0]->expr, $scope))->toBeFalse()
        ->and(invade($collector)->hasBladeCode($nodes[1]->expr, $scope))->toBeFalse();
});

it('recognises decoded results without treating closures or conditions as decoded values', function (string $code, bool $decoded): void {
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $collector = new Cwe94Collector($provider);
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

    expect(invade($collector)->containsDecodedData($node, $this->createStub(Scope::class)))->toBe($decoded);
})->with([
    'json' => ['json_decode($value)', true],
    'base64' => ['BASE64_DECODE($value)', true],
    'url' => ['urldecode($value)', true],
    'raw url' => ['rawurldecode($value)', true],
    'shadowed function' => ['\\App\\base64_decode($value)', false],
    'other function' => ['other($value)', false],
    'missing argument' => ['json_decode()', false],
    'callable' => ['base64_decode(...)', false],
    'dynamic function' => ['$function($value)', false],
    'closure' => ['function () { return base64_decode("a"); }', false],
    'arrow' => ['fn () => base64_decode("a")', false],
    'ternary first result' => ['$condition ? base64_decode($value) : $value', true],
    'ternary second result' => ['$condition ? $value : base64_decode($value)', true],
    'ternary selector' => ['base64_decode($value) ? $value : $value', false],
    'ternary short result' => ['base64_decode($value) ?: $value', true],
    'match result' => ['match ($value) { 1 => base64_decode($value), default => $value }', true],
    'match selector' => ['match (base64_decode($value)) { default => $value }', false],
    'nested argument' => ['trim(base64_decode($value))', true],
]);

it('matches only supported Storage disk load expressions', function (string $code, ?array $expected, bool $enabled): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => $expression instanceof Node\Scalar\String_
        ? new ConstantStringType($expression->value)
        : new MixedType());
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class), $enabled);
    $node = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;

    expect(invade($collector)->storageLoadPath($node, $scope))->toBe($expected);
})->with([
    'positional' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path('out.php')", ['disk' => 'local', 'path' => 'out.php'], true],
    'named' => ["\\Illuminate\\Support\\Facades\\Storage::disk(name: 'local')->path(path: 'out.php')", ['disk' => 'local', 'path' => 'out.php'], true],
    'case insensitive methods' => ["\\Illuminate\\Support\\Facades\\Storage::DISK('local')->PATH('out.php')", ['disk' => 'local', 'path' => 'out.php'], true],
    'disabled' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path('out.php')", null, false],
    'dynamic disk' => ["\\Illuminate\\Support\\Facades\\Storage::disk(\$disk)->path('out.php')", null, true],
    'dynamic path' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path(\$path)", null, true],
    'default disk' => ["\\Illuminate\\Support\\Facades\\Storage::disk()->path('out.php')", null, true],
    'other class' => ["\\App\\Storage::disk('local')->path('out.php')", null, true],
    'dynamic class' => ["\$storage::disk('local')->path('out.php')", null, true],
    'other disk method' => ["\\Illuminate\\Support\\Facades\\Storage::drive('local')->path('out.php')", null, true],
    'dynamic disk method' => ["\\Illuminate\\Support\\Facades\\Storage::\$method('local')->path('out.php')", null, true],
    'unpacked disk' => ["\\Illuminate\\Support\\Facades\\Storage::disk(...\$args)->path('out.php')", null, true],
    'other path method' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->url('out.php')", null, true],
    'dynamic path method' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->\$method('out.php')", null, true],
    'missing path' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path()", null, true],
    'unpacked path' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path(...\$args)", null, true],
    'path callable' => ["\\Illuminate\\Support\\Facades\\Storage::disk('local')->path(...)", null, true],
]);

it('keeps disk identity only with one resolved Storage write path', function (): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('resolveName')->willReturnCallback(static fn (Node\Name $name): string => $name->toString());
    $scope->method('getType')->willReturnCallback(static fn (Expr $expression): Type => match (true) {
        $expression instanceof Node\Scalar\String_ => new ConstantStringType($expression->value),
        $expression instanceof Expr\Variable => new PHPStan\Type\UnionType([new ConstantStringType('one.php'), new ConstantStringType('two.php')]),
        $expression instanceof Expr\StaticCall => new ObjectType('Illuminate\\Filesystem\\FilesystemAdapter'),
        default => new MixedType(),
    });
    $node = (new ParserFactory())->createForHostVersion()->parse(
        '<?php \\Illuminate\\Support\\Facades\\Storage::disk("local")->put($path, "<?php return 1;");',
    )[0]->expr;
    $event = (new Cwe94Collector($this->createStub(ReflectionProvider::class), true))->processNode($node, $scope);

    expect($event)->not->toBeNull()->not->toHaveKey('path')->not->toHaveKey('disk');
});

it('ignores non-node array items during decoded-data inspection', function (): void {
    $expression = new class () extends Expr {
        public array $items = ['text'];

        public function getType(): string
        {
            return 'Values';
        }

        public function getSubNodeNames(): array
        {
            return ['items'];
        }
    };
    $collector = new Cwe94Collector($this->createStub(ReflectionProvider::class));

    expect(invade($collector)->containsDecodedData($expression, $this->createStub(Scope::class)))->toBeFalse();
});
