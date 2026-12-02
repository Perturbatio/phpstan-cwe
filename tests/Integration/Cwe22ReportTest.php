<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22LaravelCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22Rule;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;

class Cwe22ReportTestCase extends RuleTestCase
{
    protected function getRule(): Rule
    {
        return new Cwe22Rule();
    }

    public function reportPaths(array $data, int $minimumProbability = 0): array
    {
        return (new Cwe22Rule($minimumProbability))->processNode(
            new CollectedDataNode($data, false),
            $this->createStub(Scope::class),
        );
    }
}

uses(Cwe22ReportTestCase::class);

covers(Cwe22Rule::class);

function cwe22ReportSink(array $changes = []): array
{
    return array_replace([
        'kind' => 'sink',
        'scope' => 'Files::show',
        'offset' => 20,
        'startOffset' => 19,
        'line' => 7,
        'expression' => 'filename: $path',
        'request' => true,
        'variables' => [],
    ], $changes);
}

function cwe22ReportAssignment(array $changes = []): array
{
    return array_replace([
        'kind' => 'assignment',
        'scope' => 'Files::show',
        'offset' => 10,
        'startOffset' => 9,
        'variable' => 'path',
        'request' => true,
        'variables' => [],
    ], $changes);
}

it('validates the probability range and exposes the rule defaults', function (): void {
    expect(invade(new Cwe22Rule())->minProbability)->toBe(0)
        ->and(Cwe22Rule::getProbability())->toBe(80)
        ->and($this->getRule()->getNodeType())->toBe(CollectedDataNode::class)
        ->and(fn () => new Cwe22Rule(-1))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Cwe22Rule(101))->toThrow(InvalidArgumentException::class);
});

it('reports the full contract for either collector at the probability boundary', function (string $collector): void {
    $file = __DIR__ . '/../fixtures/CWE-22/laravel.php';
    $fingerprint = CweFingerprint::make(22, [$file, 'Files::show', 'filename: $path']);
    $data = [$file => [$collector => [cwe22ReportSink()]]];
    $reports = $this->reportPaths($data, 80);

    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getFile())->toBe($file)
        ->and($reports[0]->getLine())->toBe(7)
        ->and($reports[0]->getIdentifier())->toBe('phpstanCwe.cwe22')
        ->and($reports[0]->getMetadata())->toBe([
            'cwe' => 22,
            'severity' => 'high',
            'probability' => 80,
            'url' => 'https://cwe.mitre.org/data/definitions/22.html',
            'fingerprint' => $fingerprint,
        ])
        ->and($reports[0]->getMessage())->toBe(
            'CWE-22: Request input is used in a file path. Select a path from a fixed allow-list, or ensure that the path cannot read a file outside of a fixed directory.'
            . ' Severity: high. Probability: 80%. Fingerprint: ' . $fingerprint . '. https://cwe.mitre.org/data/definitions/22.html',
        )
        ->and($reports[0]->getTip())->toBe(
            'Only ignore this finding if you have checked that the file path is safe. Give a reason with at least two words: // @phpstan-ignore phpstanCwe.cwe22.'
            . $fingerprint . ' (<reason>)',
        )
        ->and($this->reportPaths($data, 81))->toBe([]);
})->with([Cwe22Collector::class, Cwe22LaravelCollector::class]);

it('merges batches and collectors while preserving copies and replacement assignments', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-22/php.php';
    $otherFile = __DIR__ . '/../fixtures/CWE-22/laravel.php';
    $events = [
        null,
        cwe22ReportSink(['offset' => 40, 'request' => false, 'variables' => ['copy'], 'line' => 11]),
        ['kind' => 'many', 'events' => [
            cwe22ReportAssignment(),
            cwe22ReportAssignment(['offset' => 15, 'variable' => 'copy', 'request' => false, 'variables' => ['path']]),
        ]],
        cwe22ReportAssignment(['offset' => 25, 'request' => false]),
        cwe22ReportSink(['offset' => 30, 'request' => false, 'variables' => ['path'], 'line' => 10]),
        cwe22ReportSink(['offset' => 50, 'request' => false, 'variables' => ['missing'], 'line' => 12]),
    ];
    $reports = $this->reportPaths([
        $file => [
            Cwe22Collector::class => $events,
            Cwe22LaravelCollector::class => [cwe22ReportSink(['offset' => 60, 'line' => 13])],
        ],
        $otherFile => [
            Cwe22LaravelCollector::class => [cwe22ReportSink(['request' => false, 'variables' => ['copy']])],
        ],
    ]);

    expect(array_map(static fn ($report): int => $report->getLine(), $reports))->toBe([11, 13])
        ->and(array_map(static fn ($report): string => $report->getFile(), $reports))->toBe([$file, $file]);
});

it('keeps named scopes and closure assignments separate', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-22/php.php';
    $reports = $this->reportPaths([
        $file => [Cwe22Collector::class => [
            cwe22ReportAssignment(),
            ['kind' => 'scope', 'scope' => 'Files::show', 'offset' => 15, 'endOffset' => 50],
            cwe22ReportAssignment(['offset' => 25, 'startOffset' => 24, 'request' => false]),
            cwe22ReportSink(['offset' => 30, 'startOffset' => 29, 'request' => false, 'variables' => ['path']]),
            cwe22ReportSink(['offset' => 60, 'startOffset' => 59, 'request' => false, 'variables' => ['path'], 'line' => 15]),
            cwe22ReportSink(['offset' => 70, 'startOffset' => 69, 'scope' => 'Other::show', 'request' => false, 'variables' => ['path']]),
            cwe22ReportSink(['offset' => 35, 'startOffset' => 34, 'line' => 9]),
        ]],
    ]);

    expect(array_map(static fn ($report): int => $report->getLine(), $reports))->toBe([9, 15])
        ->and($reports[0]->getMetadata()['fingerprint'])->toBe(
            CweFingerprint::make(22, [$file, 'Files::show::closure1', 'filename: $path']),
        );
});

it('uses the sink start position to isolate a call that contains a closure', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-22/php.php';
    $reports = $this->reportPaths([
        $file => [Cwe22Collector::class => [
            cwe22ReportAssignment(),
            ['kind' => 'scope', 'scope' => 'Files::show', 'offset' => 25, 'endOffset' => 50],
            cwe22ReportSink(['offset' => 30, 'startOffset' => 20, 'request' => false, 'variables' => ['path']]),
        ]],
    ]);

    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getMetadata()['fingerprint'])->toBe(
            CweFingerprint::make(22, [$file, 'Files::show', 'filename: $path']),
        );
});

it('consumes only the matching CWE annotation and reports annotation-only files', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-22/php.php';
    $staleFile = __DIR__ . '/../fixtures/CWE-22/laravel.php';
    $annotation = [
        'cwe' => 22,
        'file' => $file,
        'line' => 6,
        'startOffset' => 18,
        'endOffset' => 21,
        'startLine' => 7,
        'endLine' => 7,
        'fingerprint' => CweFingerprint::make(22, [$file, 'Files::show', 'filename: $path']),
        'reason' => 'Reviewed path',
    ];
    $reports = $this->reportPaths([
        $file => [
            Cwe22Collector::class => [cwe22ReportSink()],
            CweIgnoreCollector::class => [[$annotation, array_replace($annotation, ['cwe' => 79])]],
        ],
        $staleFile => [
            CweIgnoreCollector::class => [[array_replace($annotation, ['file' => $staleFile])]],
        ],
    ]);

    expect($reports)->toHaveCount(1)
        ->and($reports[0]->getIdentifier())->toBe('phpstanCwe.unmatchedAnnotation')
        ->and($reports[0]->getFile())->toBe($staleFile);
});
