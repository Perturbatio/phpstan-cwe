<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Blade\AnalysedFileCollector;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe352\Cwe352LaravelRule;
use Perturbatio\PhpstanCwe\Rules\Cwe352\LaravelCsrfScanner;
use PhpParser\ParserFactory;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Parser\Parser;

covers(Cwe352LaravelRule::class);

function makeCwe352Rule(?array $nodes = null, int $minimumProbability = 0): Cwe352LaravelRule
{
    $parser = new class ($nodes) implements Parser {
        public function __construct(private readonly ?array $nodes)
        {
        }

        public function parseFile(string $file): array
        {
            return $this->nodes ?? [];
        }

        public function parseString(string $source): array
        {
            return $this->nodes ?? [];
        }
    };

    return new Cwe352LaravelRule($parser, new LaravelCsrfScanner(), $minimumProbability);
}

it('reports route findings with the standard CWE metadata', function (): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::post('/open', fn () => null);
PHP);
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $rule = makeCwe352Rule($nodes);
    $reports = $rule->processNode(
        new CollectedDataNode([$file => [AnalysedFileCollector::class => [true]]], false),
        $this->createStub(Scope::class),
    );

    expect($rule->getNodeType())->toBe(CollectedDataNode::class)
        ->and($reports)->toHaveCount(1)
        ->and($reports[0]->getMessage())->toContain(
            "CWE-352: Laravel route post('/open') has no recognised CSRF protection.",
            'Severity: high.',
            'Probability: 85%.',
            'https://cwe.mitre.org/data/definitions/352.html',
        )
        ->and($reports[0]->getIdentifier())->toBe('phpstanCwe.cwe352')
        ->and($reports[0]->getFile())->toBe($file)
        ->and($reports[0]->getLine())->toBe(3)
        ->and($reports[0]->getMetadata())->toBe([
            'cwe' => 352,
            'severity' => 'high',
            'probability' => 85,
            'url' => 'https://cwe.mitre.org/data/definitions/352.html',
            'fingerprint' => CweFingerprint::make(352, [$file, "post('/open')"]),
        ])
        ->and($reports[0]->getTip())->toContain('@phpstan-ignore phpstanCwe.cwe352.');
});

it('does not parse files when PHPStan has no analyzed files', function (): void {
    $parser = $this->createMock(Parser::class);
    $parser->expects($this->never())->method('parseFile');
    $rule = new Cwe352LaravelRule($parser, new LaravelCsrfScanner());

    expect($rule->processNode(new CollectedDataNode([], false), $this->createStub(Scope::class)))->toBe([]);
});

it('adds Sanctum guidance only to findings with Sanctum authentication', function (): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::post('/sanctum', fn () => null)->middleware('auth:sanctum');
Route::post('/other', fn () => null)->middleware('auth:api');
PHP);
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $reports = makeCwe352Rule($nodes)->processNode(
        new CollectedDataNode([$file => [AnalysedFileCollector::class => [true]]], false),
        $this->createStub(Scope::class),
    );
    $sanctumFingerprint = CweFingerprint::make(352, [$file, "post('/sanctum')"]);
    $otherFingerprint = CweFingerprint::make(352, [$file, "post('/other')"]);

    expect($reports)->toHaveCount(2)
        ->and($reports[0]->getLine())->toBe(3)
        ->and($reports[0]->getIdentifier())->toBe('phpstanCwe.cwe352')
        ->and($reports[0]->getMetadata()['probability'])->toBe(55)
        ->and($reports[0]->getTip())->toBe(
            'Check the Sanctum authentication and stateful middleware configuration. If the route accepts session cookies, check that CSRF token validation applies and that the route is not excluded. If the route is bearer-token-only, check that cookies cannot authenticate requests.'
            . "\n" . \Perturbatio\PhpstanCwe\Ignore\CweIgnoreSet::tip(352, $sanctumFingerprint, 'this route'),
        )
        ->and($reports[1]->getTip())->toBe(\Perturbatio\PhpstanCwe\Ignore\CweIgnoreSet::tip(352, $otherFingerprint, 'this route'));
});

it('keeps the minimum probability default at zero', function (): void {
    $parameter = (new ReflectionMethod(Cwe352LaravelRule::class, '__construct'))->getParameters()[2];
    $rule = new Cwe352LaravelRule($this->createStub(Parser::class), new LaravelCsrfScanner());

    expect($parameter->getDefaultValue())->toBe(0)
        ->and($rule->getNodeType())->toBe(CollectedDataNode::class);
});

it('filters findings below the configured probability minimum', function (): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('/read', fn () => null);
PHP);
    $rule = makeCwe352Rule($nodes, 46);
    $reports = $rule->processNode(
        new CollectedDataNode([dirname(__DIR__) . '/fixtures/CWE-352/laravel.php' => [AnalysedFileCollector::class => [true]]], false),
        $this->createStub(Scope::class),
    );

    expect($reports)->toBe([]);
});

it('allows a valid fingerprint ignore annotation', function (): void {
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::post('/open', fn () => null);
PHP);
    $fingerprint = CweFingerprint::make(352, [$file, "post('/open')"]);
    $ignore = [[
        'cwe' => 352,
        'file' => $file,
        'line' => 3,
        'startOffset' => 0,
        'endOffset' => 0,
        'startLine' => 3,
        'endLine' => 3,
        'fingerprint' => $fingerprint,
        'reason' => 'Reviewed route',
    ]];
    $rule = makeCwe352Rule($nodes);
    $data = new CollectedDataNode([
        $file => [
            AnalysedFileCollector::class => [true],
            CweIgnoreCollector::class => [$ignore],
        ],
    ], false);

    expect($rule->processNode($data, $this->createStub(Scope::class)))->toBe([]);
});

it('continues reporting after ignored and filtered route findings', function (): void {
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::post('/ignored', fn () => null);
Route::get('/filtered', fn () => null);
Route::post('/reported', fn () => null);
PHP);
    $fingerprint = CweFingerprint::make(352, [$file, "post('/ignored')"]);
    $ignore = [[
        'cwe' => 352,
        'file' => $file,
        'line' => 3,
        'startOffset' => 0,
        'endOffset' => 0,
        'startLine' => 3,
        'endLine' => 3,
        'fingerprint' => $fingerprint,
        'reason' => 'Reviewed route',
    ]];
    $rule = makeCwe352Rule($nodes, 85);
    $data = new CollectedDataNode([
        $file => [
            AnalysedFileCollector::class => [true],
            CweIgnoreCollector::class => [$ignore],
        ],
    ], false);
    $reports = $rule->processNode($data, $this->createStub(Scope::class));

    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getMessage())->toContain("Laravel route post('/reported')")
        ->and($reports[0]->getLine())->toBe(5);
});

it('reports stale annotations even when the finding is filtered', function (): void {
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::post('/open', fn () => null);
PHP);
    $ignore = [[
        'cwe' => 352,
        'file' => $file,
        'line' => 2,
        'startOffset' => 0,
        'endOffset' => 0,
        'startLine' => 3,
        'endLine' => 3,
        'fingerprint' => str_repeat('a', 64),
        'reason' => 'Reviewed route',
    ]];
    $rule = makeCwe352Rule($nodes, 100);
    $data = new CollectedDataNode([
        $file => [
            AnalysedFileCollector::class => [true],
            CweIgnoreCollector::class => [$ignore],
        ],
    ], false);
    $reports = $rule->processNode($data, $this->createStub(Scope::class));

    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getIdentifier())->toBe('phpstanCwe.unmatchedAnnotation')
        ->and($reports[0]->getLine())->toBe(2)
        ->and($reports[0]->getMessage())->toContain('CWE-352');
});

it('rejects probability limits outside zero to one hundred', function (int $minimum): void {
    expect(fn () => makeCwe352Rule([], $minimum))->toThrow(InvalidArgumentException::class);
})->with([-1, 101]);
