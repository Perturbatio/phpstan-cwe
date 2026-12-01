<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22LaravelCollector;
use PhpParser\Node;
use PhpParser\Node\Name;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Testing\PHPStanTestCase;
use PHPStan\Type\MixedType;
use PHPStan\Type\ObjectType;
use PHPStan\Type\Type;

class Cwe22LaravelCollectorTestCase extends PHPStanTestCase
{
    protected function collector(): Cwe22LaravelCollector
    {
        $provider = $this->createStub(ReflectionProvider::class);
        $provider->method('resolveFunctionName')->willReturnCallback(
            static fn (Name $name): string => $name->toString(),
        );

        return new Cwe22LaravelCollector($provider);
    }

    protected function scope(?Type $receiverType = null, bool $resolveNames = true): Scope
    {
        $scope = $this->createStub(Scope::class);
        $scope->method('getType')->willReturn($receiverType ?? new MixedType());
        $scope->method('resolveName')->willReturnCallback(
            static fn (Name $name): string => !$resolveNames
                ? $name->toString()
                : match (strtolower($name->toString())) {
                    'file', 'localfile' => 'Illuminate\\Support\\Facades\\FILE',
                    'route' => 'Illuminate\\Support\\Facades\\Route',
                    default => $name->toString(),
                },
        );

        return $scope;
    }

    protected function expression(string $code): Node
    {
        return (new ParserFactory())->createForHostVersion()->parse('<?php ' . $code . ';')[0]->expr;
    }
}

uses(Cwe22LaravelCollectorTestCase::class);

covers(Cwe22LaravelCollector::class);

it('collects each supported Laravel facade path method', function (string $method): void {
    $event = $this->collector()->processNode(
        $this->expression('File::' . $method . '(path: $_GET["path"])'),
        $this->scope(),
    );

    expect($event)
        ->toMatchArray([
            'kind' => 'sink',
            'expression' => 'path: $_GET["path"]',
            'request' => true,
        ]);
})->with([
    'get', 'sharedGet', 'put', 'append', 'prepend', 'delete', 'exists',
    'missing', 'size', 'lastModified', 'type', 'mimeType',
]);

it('selects positional paths for facade methods', function (string $method): void {
    $event = $this->collector()->processNode(
        $this->expression('File::' . $method . '($_GET["path"])'),
        $this->scope(),
    );

    expect($event['expression'])->toBe('path: $_GET["path"]');
})->with([
    'get', 'sharedGet', 'put', 'append', 'prepend', 'delete', 'exists',
    'missing', 'size', 'lastModified', 'type', 'mimeType',
]);

it('collects both path arguments for facade copy and move calls', function (string $method): void {
    $event = $this->collector()->processNode(
        $this->expression('File::' . $method . '($_GET["source"], $_POST["target"])'),
        $this->scope(),
    );

    expect($event['kind'])->toBe('many')
        ->and(array_column($event['events'], 'expression'))->toBe([
            'source: $_GET["source"]',
            'target: $_POST["target"]',
        ])
        ->and(array_column($event['events'], 'request'))->toBe([true, true]);
})->with(['copy', 'move']);

it('selects named copy and move arguments', function (string $method): void {
    $event = $this->collector()->processNode(
        $this->expression('File::' . $method . '(target: $_POST["target"], path: $_GET["source"])'),
        $this->scope(),
    );

    expect(array_column($event['events'], 'expression'))->toBe([
        'target: $_POST["target"]',
        'source: $_GET["source"]',
    ]);
})->with(['copy', 'move']);

it('recognizes facade names and methods without case sensitivity', function (): void {
    $event = $this->collector()->processNode(
        $this->expression('FILE::GET($_GET["path"])'),
        $this->scope(null, false),
    );

    expect($event['expression'])->toBe('path: $_GET["path"]');
});

it('recognizes a facade alias resolved to the file facade', function (): void {
    $event = $this->collector()->processNode(
        $this->expression('LocalFile::GET($_GET["path"])'),
        $this->scope(),
    );

    expect($event['expression'])->toBe('path: $_GET["path"]');
});

it('includes Laravel request input in Laravel filesystem paths', function (): void {
    $event = $this->collector()->processNode(
        $this->expression('File::get(request("path"))'),
        $this->scope(),
    );

    expect($event['request'])->toBeTrue();
});

it('collects paths from typed filesystem and response factory methods', function (
    string $code,
    string $type,
    array $expressions,
): void {
    $event = $this->collector()->processNode(
        $this->expression($code),
        $this->scope(new ObjectType($type)),
    );
    $collectedExpressions = $event['kind'] === 'many'
        ? array_column($event['events'], 'expression')
        : [$event['expression']];

    expect($collectedExpressions)->toBe($expressions);
})->with([
    'filesystem get' => [
        '$filesystem->get($_GET["path"])',
        'Illuminate\\Filesystem\\Filesystem',
        ['path: $_GET["path"]'],
    ],
    'filesystem get ignores method case' => [
        '$filesystem->GET($_GET["path"])',
        'Illuminate\\Filesystem\\Filesystem',
        ['path: $_GET["path"]'],
    ],
    'filesystem move source and target' => [
        '$filesystem->move($_GET["source"], $_POST["target"])',
        'Illuminate\\Filesystem\\Filesystem',
        ['source: $_GET["source"]', 'target: $_POST["target"]'],
    ],
    'response file' => [
        '$response->file($_GET["path"])',
        'Illuminate\\Contracts\\Routing\\ResponseFactory',
        ['file: $_GET["path"]'],
    ],
    'response file ignores method case' => [
        '$response->FILE($_GET["path"])',
        'Illuminate\\Contracts\\Routing\\ResponseFactory',
        ['file: $_GET["path"]'],
    ],
]);

it('selects named filesystem and response factory paths', function (
    string $code,
    string $type,
    string $expected,
): void {
    $event = $this->collector()->processNode(
        $this->expression($code),
        $this->scope(new ObjectType($type)),
    );

    expect($event['expression'])->toBe($expected);
})->with([
    'filesystem get' => [
        '$filesystem->get(path: $_GET["path"])',
        'Illuminate\\Filesystem\\Filesystem',
        'path: $_GET["path"]',
    ],
    'response file' => [
        '$response->file(file: $_GET["path"])',
        'Illuminate\\Contracts\\Routing\\ResponseFactory',
        'file: $_GET["path"]',
    ],
]);

it('collects native paths before Laravel-specific paths', function (): void {
    $event = $this->collector()->processNode(
        $this->expression('file_get_contents($_GET["path"])'),
        $this->scope(),
    );

    expect($event)->toMatchArray([
        'kind' => 'sink',
        'expression' => 'filename: $_GET["path"]',
        'request' => true,
    ]);
});

it('collects Laravel route parameters as request assignments', function (): void {
    $call = $this->expression('Route::get("/{file}", fn ($file) => $file)');

    expect($this->collector()->processNode($call, $this->scope()))->toBe([
        'kind' => 'many',
        'events' => [[
            'kind' => 'assignment',
            'scope' => '::file',
            'offset' => $call->args[1]->value->params[0]->getStartTokenPos(),
            'startOffset' => $call->args[1]->value->params[0]->getStartTokenPos(),
            'variable' => 'file',
            'request' => true,
            'variables' => [],
        ]],
    ]);
});

it('does not collect unsupported Laravel calls', function (string $code, ?Type $receiverType): void {
    expect($this->collector()->processNode(
        $this->expression($code),
        $this->scope($receiverType),
    ))->toBeNull();
})->with([
    'unrelated facade' => ['Other::get($_GET["path"])', null],
    'unsupported facade method' => ['File::unknown($_GET["path"])', null],
    'facade first class callable' => ['File::get(...)', null],
    'dynamic facade class' => ['$class::get($_GET["path"])', null],
    'dynamic facade method' => ['$file::$method($_GET["path"])', null],
    'dynamic facade method name' => ['File::$method($_GET["path"])', null],
    'filesystem with unrelated receiver' => [
        '$filesystem->get($_GET["path"])',
        new ObjectType('stdClass'),
    ],
    'unsupported filesystem method' => [
        '$filesystem->unknown($_GET["path"])',
        new ObjectType('Illuminate\\Filesystem\\Filesystem'),
    ],
    'filesystem first class callable' => [
        '$filesystem->get(...)',
        new ObjectType('Illuminate\\Filesystem\\Filesystem'),
    ],
    'dynamic filesystem method' => [
        '$filesystem->$method($_GET["path"])',
        new ObjectType('Illuminate\\Filesystem\\Filesystem'),
    ],
    'response factory with unrelated receiver' => [
        '$response->file($_GET["path"])',
        new ObjectType('stdClass'),
    ],
    'static call is not a response factory method' => [
        'Other::file($_GET["path"])',
        new ObjectType('Illuminate\\Contracts\\Routing\\ResponseFactory'),
    ],
    'unsupported response factory method' => [
        '$response->download($_GET["path"])',
        new ObjectType('Illuminate\\Contracts\\Routing\\ResponseFactory'),
    ],
    'response factory first class callable' => [
        '$response->file(...)',
        new ObjectType('Illuminate\\Contracts\\Routing\\ResponseFactory'),
    ],
    'dynamic response factory method' => [
        '$response->$method($_GET["path"])',
        new ObjectType('Illuminate\\Contracts\\Routing\\ResponseFactory'),
    ],
]);
