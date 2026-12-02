<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22Collector;
use PhpParser\Node;
use PhpParser\Node\Arg;
use PhpParser\Node\ArgPlaceholder;
use PhpParser\Node\Expr;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\Variable;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar\String_;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Testing\PHPStanTestCase;

class Cwe22CollectorTestCase extends PHPStanTestCase
{
    protected function collector(?string $resolvedFunction = null, bool $resolveNames = true): Cwe22Collector
    {
        $provider = $this->createStub(ReflectionProvider::class);
        $provider->method('resolveFunctionName')->willReturnCallback(
            static fn (Name $name): ?string => $resolveNames ? $name->toString() : $resolvedFunction,
        );

        return new Cwe22Collector($provider);
    }

    protected function scope(?string $className = null, ?string $functionName = null): Scope
    {
        $scope = $this->createStub(Scope::class);
        $scope->method('getFunctionName')->willReturn($functionName);
        if ($className !== null) {
            $class = $this->getContainer()->getByType(ReflectionProvider::class)->getClass($className);
            $scope->method('getClassReflection')->willReturn($class);
        }

        return $scope;
    }

    protected function expression(string $code): Expr
    {
        return (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    }
}

uses(Cwe22CollectorTestCase::class);

covers(Cwe22Collector::class);

it('exposes its node type and disables Laravel input by default', function (): void {
    $collector = $this->collector();

    expect($collector->getNodeType())->toBe(Node::class)
        ->and(invade($collector)->includeLaravelInput)->toBeFalse()
        ->and($collector->processNode(
            $this->expression("file_get_contents(request('file'))"),
            $this->scope(),
        )['request'])->toBeFalse();
});

it('records exact scope boundaries for closures and arrow functions', function (bool $arrow): void {
    $node = $arrow
        ? new Expr\ArrowFunction(['expr' => new String_('fixed')])
        : new Expr\Closure();
    $node->setAttributes(['startTokenPos' => 12, 'endTokenPos' => 40]);

    expect($this->collector()->processNode($node, $this->scope(stdClass::class, 'show')))->toBe([
        'kind' => 'scope',
        'scope' => 'stdClass::show',
        'offset' => 12,
        'endOffset' => 40,
    ]);
})->with([false, true]);

it('records assignment facts and distinct variable dependencies', function (string $code, bool $request, array $variables): void {
    $node = $this->expression($code);
    $node->setAttributes(['startTokenPos' => 3, 'endTokenPos' => 21]);

    expect($this->collector()->processNode($node, $this->scope()))->toBe([
        'kind' => 'assignment',
        'scope' => '::file',
        'offset' => 21,
        'startOffset' => 3,
        'variable' => 'path',
        'request' => $request,
        'variables' => $variables,
    ]);
})->with([
    'direct input' => ['$path = $_GET["file"]', true, []],
    'fixed replacement' => ['$path = "/fixed.txt"', false, []],
    'copy' => ['$path = $source', false, ['source']],
    'distinct dependencies' => ['$path = $source . $source . $suffix', false, ['source', 'suffix']],
    'concatenation' => ['$path .= $source', false, ['source', 'path']],
    'self concatenation' => ['$path .= $path . $suffix', false, ['path', 'suffix']],
    'request concatenation' => ['$path .= $_POST["file"]', true, ['path']],
]);

it('does not collect unsupported assignment targets or operators', function (string $code): void {
    expect($this->collector()->processNode($this->expression($code), $this->scope()))->toBeNull();
})->with([
    '$object->path = $_GET["file"]',
    '$paths["file"] = $_GET["file"]',
    '$$name = $_GET["file"]',
    '$object->path .= $_GET["file"]',
    '$$name .= $_GET["file"]',
    '$path += $_GET["file"]',
]);

it('collects each native path function with its full sink identity', function (string $function, string $label): void {
    $node = new FuncCall(new Name(strtoupper($function)), [new Arg(new Variable('_GET'))], [
        'startTokenPos' => 7, 'endTokenPos' => 23, 'startLine' => 11,
    ]);

    expect($this->collector()->processNode($node, $this->scope(null, 'read')))->toBe([
        'kind' => 'sink',
        'scope' => '::read',
        'offset' => 7,
        'startOffset' => 7,
        'line' => 11,
        'expression' => $label . ': $_GET',
        'request' => true,
        'variables' => [],
    ]);
})->with([
    ['file_get_contents', 'filename'], ['file_put_contents', 'filename'],
    ['fopen', 'filename'], ['readfile', 'filename'], ['unlink', 'filename'],
    ['mkdir', 'directory'], ['rmdir', 'directory'], ['scandir', 'directory'],
]);

it('records both source and target paths as separate sink events', function (string $function): void {
    $node = $this->expression($function . '($source, $_POST["target"], $context)');
    $node->setAttributes(['startTokenPos' => 5, 'startLine' => 9]);
    $base = [
        'kind' => 'sink', 'scope' => 'stdClass::file', 'offset' => 5,
        'startOffset' => 5, 'line' => 9,
    ];

    expect($this->collector()->processNode($node, $this->scope(stdClass::class)))->toBe([
        'kind' => 'many',
        'events' => [
            $base + ['expression' => 'source: $source', 'request' => false, 'variables' => ['source']],
            $base + ['expression' => 'target: $_POST["target"]', 'request' => true, 'variables' => []],
        ],
    ]);
})->with(['copy', 'rename', 'move_uploaded_file']);

it('selects named path arguments without collecting data or context', function (string $code, array $expected): void {
    $event = $this->collector()->processNode($this->expression($code), $this->scope());
    $events = $event === null ? [] : ($event['kind'] === 'many' ? $event['events'] : [$event]);

    expect(array_column($events, 'expression'))->toBe($expected);
})->with([
    ['file_get_contents(filename: $path)', ['filename: $path']],
    ['file_get_contents(FILENAME: $path)', ['filename: $path']],
    ['mkdir(directory: $path)', ['directory: $path']],
    ['copy(to: $target, from: $source)', ['target: $target', 'source: $source']],
    ['copy(source: $source, destination: $target)', ['source: $source', 'target: $target']],
    ['move_uploaded_file(filename: $source, to: $target)', ['source: $source', 'target: $target']],
    ['copy(pathname: $source, target: $target)', ['source: $source', 'target: $target']],
    ['file_put_contents("/fixed", data: $_GET["data"])', ['filename: "/fixed"']],
    ['copy(context: $context, to: $target)', ['target: $target']],
    ['file_get_contents(context: $context)', []],
    ['file_get_contents()', []],
    ['copy()', []],
]);

it('skips placeholders without moving the next argument into the wrong position', function (): void {
    $node = new FuncCall(new Name('copy'), [
        new ArgPlaceholder(),
        new Arg(new Variable('target')),
        new Arg(new Variable('context')),
    ]);
    $event = $this->collector()->processNode($node, $this->scope());

    expect($event['kind'])->toBe('sink')
        ->and($event['expression'])->toBe('target: $target')
        ->and($event['variables'])->toBe(['target']);
});

it('selects the first path position when argument aliases overlap', function (): void {
    $path = new Variable('path');
    $arguments = [new Arg($path, name: new Node\Identifier('path'))];
    $positions = [
        0 => ['label' => 'source', 'names' => ['path']],
        1 => ['label' => 'target', 'names' => ['path']],
    ];

    expect(invade($this->collector())->selectedArguments($arguments, $positions))->toBe(['source' => $path]);
});

it('does not collect unrelated or dynamic calls and first-class callables', function (string $code): void {
    expect($this->collector()->processNode($this->expression($code), $this->scope()))->toBeNull();
})->with([
    '$function($_GET["file"])', '$object->file_get_contents($_GET["file"])',
    'unknown($_GET["file"])', 'file_get_contents(...)', '"file_get_contents"',
]);

it('uses the resolved function rather than its written name', function (?string $resolved, bool $expected): void {
    $event = $this->collector($resolved, false)->processNode(
        new FuncCall(new Name('readPath'), [new Arg(new Variable('_GET'))]),
        $this->scope(),
    );

    expect($event !== null)->toBe($expected);
})->with([
    ['file_get_contents', true],
    ['App\\file_get_contents', false],
    [null, false],
]);

it('does not treat numeric casts or HTML escaping as path protection', function (string $code): void {
    $event = $this->collector()->processNode($this->expression('file_get_contents(' . $code . ')'), $this->scope());

    expect($event['request'])->toBeTrue();
})->with(['(int) $_GET["file"]', 'htmlspecialchars($_GET["file"])', 'basename($_GET["file"])']);
