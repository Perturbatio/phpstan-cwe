<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\RequestInput;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\ArrayItem;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\TrinaryLogic;
use PHPStan\Type\Constant\ConstantIntegerType;
use PHPStan\Type\Constant\ConstantStringType;
use PHPStan\Type\MixedType;
use PHPStan\Type\NullType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;
use PHPStan\Type\UnionType;

covers(RequestInput::class);

it('disables Laravel input by default in file path checks', function (): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php request("path");');
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('request');

    expect(RequestInput::inFilePath(
        $nodes[0]->expr,
        $scope,
        $provider,
    ))->toBeFalse();
});

it('finds input in file paths with the configured source and result rules', function (
    string $expression,
    bool $includeLaravelInput,
    bool $hasInput,
): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn(new ObjectType('Illuminate\\Http\\Request'));
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(
        static fn (Name $name): string => $name->toString(),
    );

    expect(RequestInput::inFilePath(
        $nodes[0]->expr,
        $scope,
        $provider,
        null,
        $includeLaravelInput,
    ))->toBe($hasInput);
})->with([
    'PHP superglobal' => ['$_GET["path"]', false, true],
    'Laravel helper disabled' => ['request("path")', false, false],
    'Laravel helper enabled' => ['request("path")', true, true],
    'typed request method enabled' => ['$request->input("path")', true, true],
    'typed request method disabled' => ['$request->input("path")', false, false],
    'numeric cast remains input' => ['(int) $_GET["path"]', false, true],
    'HTML escaping does not protect a path' => ['htmlspecialchars($_GET["path"])', false, true],
    'anonymous function is not executed' => ['fn () => $_GET["path"]', false, false],
    'ternary condition selects fixed paths' => [
        '$_GET["selector"] === "help" ? "help.php" : "home.php"',
        false,
        false,
    ],
    'ternary result supplies the path' => [
        '$page === "help" ? $_GET["path"] : "home.php"',
        false,
        true,
    ],
    'match selector selects fixed paths' => [
        'match ($_GET["selector"]) { "help" => "help.php", default => "home.php" }',
        false,
        false,
    ],
    'match result supplies the path' => [
        'match ($page) { "help" => $_GET["path"], default => "home.php" }',
        false,
        true,
    ],
]);

it('finds request input in child nodes but not in numeric casts or node names', function (Node $node, bool $hasInput): void {
    expect(RequestInput::inSql($node))->toBe($hasInput);
})->with([
    'get' => [new Variable('_GET'), true],
    'post' => [new Variable('_POST'), true],
    'cookie' => [new Variable('_COOKIE'), true],
    'request' => [new Variable('_REQUEST'), true],
    'ordinary variable' => [new Variable('value'), false],
    'identifier' => [new Identifier('_GET'), false],
    'integer cast' => [new Expr\Cast\Int_(new Variable('_GET')), false],
    'float cast' => [new Expr\Cast\Double(new Variable('_GET')), false],
    'array with empty item' => [new Expr\Array_([null, new ArrayItem(new Variable('_GET'))]), true],
    'empty array item' => [new Expr\Array_([null]), false],
    'static array' => [new Expr\Array_([new ArrayItem(new Variable('value'))]), false],
    'nested input' => [new Expr\BinaryOp\Concat(new Variable('value'), new Variable('_POST')), true],
]);

it('finds request input in include filenames without treating numeric casts as protection', function (
    string $expression,
    bool $hasInput,
    array $expectedVariables = [],
): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $variables = [];
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(
        static fn (Name $name): string => $name->toString(),
    );

    expect(RequestInput::inInclude(
        $nodes[0]->expr,
        $scope,
        $provider,
        static function (string $variable) use (&$variables): bool {
            $variables[] = $variable;

            return false;
        },
    ))->toBe($hasInput)
        ->and($variables)->toBe($expectedVariables);
})->with([
    'GET input' => ["\$_GET['page']", true],
    'nested GET input does not inspect index' => ['$_GET["pages"][$index]', true],
    'nested POST input does not inspect index' => ['$_POST["pages"][$index]', true],
    'nested cookie input does not inspect index' => ['$_COOKIE["pages"][$index]', true],
    'nested request input does not inspect index' => ['$_REQUEST["pages"][$index]', true],
    'POST input in basename' => ["basename(\$_POST['page'])", true],
    'cookie input after numeric cast' => ['(int) $_COOKIE["id"]', true],
    'request helper' => ["request('page')", true],
    'assigned input dependency' => ['$page', false, ['page']],
    'mixed source and dependency' => ["\$_GET['page'] . \$prefix", true, ['prefix']],
    'match selector does not supply the filename' => [
        "match (\$_GET['page']) { 'help' => __DIR__ . '/help.php', default => __DIR__ . '/home.php' }",
        false,
    ],
    'match result supplies the filename' => [
        "match (\$page) { 'help' => \$_GET['page'], default => __DIR__ . '/home.php' }",
        true,
    ],
    'ternary condition selects between fixed paths' => [
        "\$_GET['page'] === 'help' ? __DIR__ . '/help.php' : __DIR__ . '/home.php'",
        false,
    ],
    'ternary result supplies the filename' => [
        "\$page === 'help' ? \$_GET['page'] : __DIR__ . '/home.php'",
        true,
    ],
    'shorthand ternary can return its condition' => [
        "\$page ?: \$_GET['page']",
        true,
        ['page'],
    ],
    'nested match in shorthand condition selects fixed paths' => [
        '(match ($_GET["selector"]) { default => "fixed.php" }) ?: "fallback.php"',
        false,
    ],
    'nested match in shorthand fallback selects fixed paths' => [
        '"fixed.php" ?: (match ($_GET["selector"]) { default => "fallback.php" })',
        false,
    ],
    'nested match in ternary result selects fixed paths' => [
        'true ? (match ($_GET["selector"]) { default => "fixed.php" }) : "fallback.php"',
        false,
    ],
    'nested match in ternary fallback selects fixed paths' => [
        'true ? "fixed.php" : (match ($_GET["selector"]) { default => "fallback.php" })',
        false,
    ],
    'nested match in match result selects fixed paths' => [
        'match (true) { default => match ($_GET["selector"]) { default => "fixed.php" } }',
        false,
    ],
    'nested match result supplies request input' => [
        'match (true) { default => match ($_GET["selector"]) { default => $_POST["page"] } }',
        true,
    ],
    'uncalled arrow body is not a filename source' => ['fn () => $_GET["page"]', false],
]);

it('checks selectors for request input in HTML and SQL expressions', function (string $expression, bool $hasInput): void {
    $nodes = (new ParserFactory())->createForHostVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);

    expect(RequestInput::inHtml($nodes[0]->expr, $scope, $provider))->toBe($hasInput)
        ->and(RequestInput::inSql($nodes[0]->expr))->toBe($hasInput)
        ->and(RequestInput::inSql($nodes[0]->expr, $scope, $provider))->toBe($hasInput);
})->with([
    'request in ternary selector' => ['$_GET["selector"] ? "first" : "second"', true],
    'request in match selector' => ['match ($_POST["selector"]) { default => "fixed" }', true],
    'request in match case' => ['match ("fixed") { $_COOKIE["case"] => "first", default => "second" }', true],
    'fixed selectors and results' => ['match ("fixed") { "first" => "first", default => "second" }', false],
]);

it('accepts only recognised default HTML escape calls', function (
    Name|Expr $name,
    array $arguments,
    ?string $namespace,
    ?string $resolvedName,
    bool $hasInput,
): void {
    $scope = $this->createStub(Scope::class);
    $scope->method('getNamespace')->willReturn($namespace);
    $reflectionProvider = $this->createStub(ReflectionProvider::class);
    $reflectionProvider->method('resolveFunctionName')->willReturn($resolvedName);
    $call = new FuncCall($name, $arguments);

    expect(RequestInput::inHtml($call, $scope, $reflectionProvider))->toBe($hasInput)
        ->and(RequestInput::inSql($call))->toBeTrue();
})->with([
    'htmlspecialchars' => [new Name('htmlspecialchars'), [new Arg(new Variable('_GET'))], null, 'htmlspecialchars', false],
    'htmlentities' => [new Name('htmlentities'), [new Arg(new Variable('_GET'))], null, 'htmlentities', false],
    'upper case' => [new Name('HTMLENTITIES'), [new Arg(new Variable('_GET'))], null, 'HTMLENTITIES', false],
    'qualified escape' => [new Name\FullyQualified('htmlentities'), [new Arg(new Variable('_GET'))], 'App', 'htmlentities', false],
    'namespace shadow' => [new Name('htmlentities'), [new Arg(new Variable('_GET'))], 'App', 'App\\htmlentities', true],
    'unknown function' => [new Name('unknown'), [new Arg(new Variable('_GET'))], null, null, true],
    'dynamic function' => [new Variable('escape'), [new Arg(new Variable('_GET'))], null, 'htmlentities', true],
    'computed function' => [new Expr\BinaryOp\Concat(new String_('html'), new String_('entities')), [new Arg(new Variable('_GET'))], null, null, true],
    'nondefault flags' => [new Name('htmlentities'), [new Arg(new Variable('_GET')), new Arg(new Variable('flags'))], null, 'htmlentities', true],
]);

it('checks assigned input without bypassing HTML protections', function (Node $node, bool $hasInput): void {
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('htmlspecialchars');

    expect(RequestInput::inHtml(
        $node,
        $scope,
        $provider,
        static fn (string $variable): bool => $variable === 'input',
    ))->toBe($hasInput);
})->with([
    'assigned input' => [new Variable('input'), true],
    'unknown variable' => [new Variable('other'), false],
    'concatenation' => [new Expr\BinaryOp\Concat(new Variable('other'), new Variable('input')), true],
    'integer cast' => [new Expr\Cast\Int_(new Variable('input')), false],
    'float cast' => [new Expr\Cast\Double(new Variable('input')), false],
    'escape' => [new FuncCall(new Name('htmlspecialchars'), [new Arg(new Variable('input'))]), false],
]);

it('does not treat an anonymous function body as its HTML value', function (Expr $expression): void {
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $variables = [];

    expect(RequestInput::inHtml(
        new Expr\Array_([new ArrayItem($expression)]),
        $scope,
        $provider,
        static function (string $variable) use (&$variables): bool {
            $variables[] = $variable;

            return false;
        },
    ))->toBeFalse()
        ->and($variables)->toBe([])
        ->and(RequestInput::inSql($expression))->toBeTrue();
})->with([
    'closure' => [new Expr\Closure(['stmts' => [new Node\Stmt\Echo_([new Variable('_GET'), new Variable('local')])]])],
    'arrow' => [new Expr\ArrowFunction(['expr' => new Expr\BinaryOp\Concat(new Variable('_GET'), new Variable('local'))])],
]);

it('checks only returned input for directly invoked anonymous functions', function (string $expression, bool $hasInput): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturnCallback(static fn (Name $name): string => $name->toString());

    expect(RequestInput::inHtml(
        $nodes[0]->expr,
        $scope,
        $provider,
        static fn (string $variable): bool => $variable === 'outer',
    ))->toBe($hasInput);
})->with([
    'arrow returns input' => ['(fn () => $_GET["name"])()', true],
    'closure returns input' => ['(function () { return $_POST["name"]; })()', true],
    'branch returns input' => ['(function () { if (true) { return $_GET["name"]; } return "fixed"; })()', true],
    'else branch returns input' => ['(function () { if (true) {} else { return $_GET["name"]; } })()', true],
    'else branch returns fixed value' => ['(function () { if (true) {} else { return "fixed"; } })()', false],
    'nested call' => ['(fn () => (fn () => $_GET["name"])())()', true],
    'escaped arrow' => ['(fn () => htmlspecialchars($_GET["name"]))()', false],
    'escaped closure' => ['(function () { return htmlentities($_GET["name"]); })()', false],
    'numeric return' => ['(function () { return (int) $_GET["name"]; })()', false],
    'unused input' => ['(function () { $_GET["name"]; return "fixed"; })()', false],
    'empty return' => ['(function () { return; })()', false],
    'nested closure' => ['(function () { $f = function () { return $_GET["name"]; }; return "fixed"; })()', false],
    'nested function' => ['(function () { function nested() { return $_GET["name"]; } return "fixed"; })()', false],
    'return after nested function' => ['(function () { function nested() {} return $_GET["name"]; })()', true],
    'return after an earlier fixed return' => ['(function () { return "fixed"; return $_GET["name"]; })()', true],
    'unused destructuring with a gap' => ['(function () { [$first, , $third] = $parts; return "fixed"; })()', false],
    'returns an uncalled arrow' => ['(function () { return fn () => $_GET["name"]; })()', false],
    'anonymous call with an uncalled arrow argument' => ['(fn ($callback) => "fixed")(fn () => $_GET["name"])', false],
    'nested class' => ['(function () { $x = new class { function value() { return $_GET["name"]; } }; return "fixed"; })()', false],
    'captured outer value' => ['(fn () => $outer)()', true],
    'parameter shadows outer value' => ['(function ($outer) { return $outer; })("fixed")', false],
    'input argument' => ['(fn ($value) => $value)($_GET["name"])', true],
    'first class callable' => ['(fn () => $_GET["name"])(...)', false],
    'inner print returns integer' => ['(fn () => print $_GET["name"])()', false],
]);

it('accepts explicit HTML escape arguments only when their values are known and safe', function (
    string $expression,
    bool $hasInput,
): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturnCallback(static function (Node $node): PHPStan\Type\Type {
        if ($node instanceof Expr\ConstFetch && $node->name->toString() === 'ENT_QUOTES') {
            return new ConstantIntegerType(ENT_QUOTES);
        }
        if ($node instanceof Expr\ConstFetch && $node->name->toString() === 'ENT_NOQUOTES') {
            return new ConstantIntegerType(ENT_NOQUOTES);
        }
        if ($node instanceof Node\Scalar\String_) {
            return new ConstantStringType($node->value);
        }
        if ($node instanceof Variable && $node->name === 'optionalEncoding') {
            return new UnionType([new ConstantStringType('UTF-8'), new NullType()]);
        }

        return new MixedType();
    });
    $provider = $this->createStub(ReflectionProvider::class);
    $provider->method('resolveFunctionName')->willReturn('htmlspecialchars');

    expect(RequestInput::inHtml($nodes[0]->expr, $scope, $provider))->toBe($hasInput);
})->with([
    'quotes and UTF-8' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8")', false],
    'named arguments' => ['htmlspecialchars(encoding: "utf-8", string: $_GET["name"], flags: ENT_QUOTES)', false],
    'positional double encode' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8", false)', false],
    'named double encode' => ['htmlspecialchars($_GET["name"], double_encode: false)', false],
    'too many positional arguments' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, "UTF-8", false, false)', true],
    'unsafe flags' => ['htmlspecialchars($_GET["name"], ENT_NOQUOTES)', true],
    'unknown flags' => ['htmlspecialchars($_GET["name"], $flags)', true],
    'unknown encoding' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, $encoding)', true],
    'invalid encoding' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, "invalid")', true],
    'optional UTF-8 encoding' => ['htmlspecialchars($_GET["name"], ENT_QUOTES, $optionalEncoding)', true],
    'unpacked argument' => ['htmlspecialchars($_GET["name"], ...$flags)', true],
    'unpacked string argument' => ['htmlspecialchars(...$_GET)', true],
    'unknown named argument' => ['htmlspecialchars(invalid: $_GET["name"])', true],
    'duplicate argument' => ['htmlspecialchars(string: $_GET["name"], string: "fixed")', true],
    'missing string argument' => ['htmlspecialchars(double_encode: $_GET["name"])', true],
]);

it('returns false for a non-constant encoding without checking its string values', function (): void {
    $encoding = $this->createMock(Type::class);
    $encoding->method('isConstantValue')->willReturn(TrinaryLogic::createMaybe());
    $encoding->expects($this->never())->method('getConstantStrings');
    $scope = $this->createStub(Scope::class);
    $scope->method('getType')->willReturn($encoding);

    $call = new FuncCall(new Name('htmlspecialchars'), [
        new Arg(new Variable('input')),
        new Arg(new Variable('encoding'), name: new Identifier('encoding')),
    ]);

    $hasSafeHtmlArguments = new ReflectionMethod(RequestInput::class, 'hasSafeHtmlArguments');

    expect($hasSafeHtmlArguments->invoke(null, $call, $scope))->toBeFalse();
});

it('checks called input callbacks and their arguments', function (string $expression, bool $hasInput): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse('<?php ' . $expression . ';');
    $scope = $this->createStub(Scope::class);
    $provider = $this->createStub(ReflectionProvider::class);

    expect(RequestInput::inHtml(
        $nodes[0]->expr,
        $scope,
        $provider,
        null,
        static fn (string $variable): bool => $variable === 'tainted',
    ))->toBe($hasInput);
})->with([
    'called input' => ['$tainted()', true],
    'unknown callback' => ['$other()', false],
    'input argument' => ['$other($_GET["name"])', true],
    'uncalled arrow argument' => ['$other(fn () => $_GET["name"])', false],
    'first class callable' => ['$tainted(...)', false],
    'captured callback' => ['(fn () => $tainted())()', true],
    'shadowed callback' => ['(fn ($tainted) => $tainted())("fixed")', false],
]);

it('visits call arguments once and does not read the callback as a plain value', function (string $expression): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse('<?php ' . $expression . ';');
    $visited = [];

    expect(RequestInput::inHtml(
        $nodes[0]->expr,
        $this->createStub(Scope::class),
        $this->createStub(ReflectionProvider::class),
        static function (string $variable) use (&$visited): bool {
            $visited[] = $variable;

            return false;
        },
    ))->toBeFalse()
        ->and($visited)->toBe(['argument']);
})->with([
    'variable call' => ['$callback($argument)'],
    'anonymous call' => ['(fn ($value) => "fixed")($argument)'],
]);

it('does not let parser errors hide valid parameter names in an anonymous call', function (): void {
    $arrow = new Expr\ArrowFunction([
        'params' => [new Node\Param(new Expr\Error()), new Node\Param(new Variable('local'))],
        'expr' => new Variable('local'),
    ]);

    expect(RequestInput::inHtml(
        new FuncCall($arrow),
        $this->createStub(Scope::class),
        $this->createStub(ReflectionProvider::class),
        static fn (string $variable): bool => $variable === 'local',
    ))->toBeFalse();
});
