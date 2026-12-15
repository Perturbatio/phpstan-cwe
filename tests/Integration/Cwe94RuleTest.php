<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Rules\Cwe94\Cwe94Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe94\Cwe94Rule;
use PHPStan\Collectors\Collector;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;

class Cwe94RuleTestCase extends RuleTestCase
{
    use AnalysesWithoutFingerprints;

    protected function getRule(): Rule
    {
        return new Cwe94Rule();
    }

    /** @return list<Collector> */
    protected function getCollectors(): array
    {
        return [
            new Cwe94Collector(self::getContainer()->getByType(ReflectionProvider::class)),
            new CweIgnoreCollector(),
        ];
    }
}

uses(Cwe94RuleTestCase::class);

covers(Cwe94Collector::class, Cwe94Rule::class);

it('reports request input written to a file included as PHP', function (): void {
    $message = 'CWE-94: Request input is written to a file used in an include or require. Do not include files that contain request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/included-input.php'], [
        [$message, 10], [$message, 17], [$message, 18], [$message, 21],
    ]);
});

it('reports included request input with each package configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/included-input.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/included-input.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([10, 17, 18, 21]);
    foreach ($messages as $message) {
        expect($message['ignorable'])->toBeTrue()
            ->and($message['message'])->toContain('Severity: high.', 'Probability: 90%.', 'https://cwe.mitre.org/data/definitions/94.html');
    }
})->with(['config/cwe94.neon', 'config/cwe94-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('uses the included path and finding type in the fingerprint', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-94/included-input.php';
    $write = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 1, 'line' => 1,
        'expression' => 'fwrite($handle, $_GET["value"])', 'request' => true, 'constant' => false,
        'php' => false, 'blade' => false, 'variables' => [], 'codeVariables' => [],
        'compiledVariables' => [], 'stream' => 'handle', 'includedInputOnly' => true,
    ];
    $open = [
        'kind' => 'assignment', 'scope' => '::file', 'offset' => 0, 'startOffset' => 0,
        'variable' => 'handle', 'expression' => '$handle = fopen(...)',
        'request' => false, 'constant' => false, 'php' => false, 'blade' => false,
        'variables' => [], 'codeVariables' => [], 'compiledVariables' => [], 'streamPath' => 'messages.out',
    ];
    $load = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 2, 'line' => 2, 'expression' => 'include',
        'request' => false, 'constant' => false, 'php' => false, 'blade' => false,
        'variables' => [], 'codeVariables' => [], 'compiledVariables' => [], 'path' => 'messages.out', 'load' => true,
    ];
    $node = new CollectedDataNode([$file => [Cwe94Collector::class => [$write, $load, $open]]], false);
    $errors = (new Cwe94Rule())->processNode($node, $this->createStub(Scope::class));

    expect($errors)->toHaveCount(1)
        ->and($errors[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(94, [
            $file, '::file', $write['expression'], '10', 'included-input', 'messages.out',
        ]));
});

it('resolves stream handles in source order without stopping at an unknown handle', function (): void {
    $events = [
        ['kind' => 'sink', 'scope' => 'one', 'offset' => 5, 'stream' => 'known'],
        ['kind' => 'assignment', 'scope' => 'one', 'offset' => 2, 'variable' => 'known', 'streamPath' => 'messages.out'],
        ['kind' => 'sink', 'scope' => 'one', 'offset' => 3, 'stream' => 'unknown'],
        ['kind' => 'sink', 'scope' => 'two', 'offset' => 4, 'stream' => 'known'],
        ['kind' => 'sink', 'scope' => 'one', 'offset' => 6, 'streamClose' => 'known'],
        ['kind' => 'sink', 'scope' => 'one', 'offset' => 7, 'stream' => 'known'],
    ];

    expect(invade(new Cwe94Rule())->resolveStreamPaths($events))->toBe(['one' => [5 => 'messages.out']]);
});

it('matches only native loads with a fixed path and the same scope', function (array $sink, array $events, array $streams, ?string $expected): void {
    expect(invade(new Cwe94Rule())->matchingLoadPath($sink, $events, $streams))->toBe($expected);
})->with([
    'native match' => [
        ['scope' => 'one', 'offset' => 1, 'path' => 'messages.out'],
        [['kind' => 'sink', 'scope' => 'one', 'path' => 'messages.out', 'load' => true]],
        [], 'messages.out',
    ],
    'stream match' => [
        ['scope' => 'one', 'offset' => 1],
        [['kind' => 'sink', 'scope' => 'one', 'path' => 'messages.out', 'load' => true]],
        ['one' => [1 => 'messages.out']], 'messages.out',
    ],
    'unknown path' => [
        ['scope' => 'one', 'offset' => 1],
        [['kind' => 'sink', 'scope' => 'one', 'load' => true]],
        [], null,
    ],
    'storage write' => [
        ['scope' => 'one', 'offset' => 1, 'path' => 'messages.out', 'disk' => 'local'],
        [['kind' => 'sink', 'scope' => 'one', 'path' => 'messages.out', 'load' => true]],
        [], null,
    ],
    'storage load' => [
        ['scope' => 'one', 'offset' => 1, 'path' => 'messages.out'],
        [['kind' => 'sink', 'scope' => 'one', 'path' => 'messages.out', 'disk' => 'local', 'load' => true]],
        [], null,
    ],
    'different scope' => [
        ['scope' => 'one', 'offset' => 1, 'path' => 'messages.out'],
        [['kind' => 'sink', 'scope' => 'two', 'path' => 'messages.out', 'load' => true]],
        [], null,
    ],
]);

it('characterises audit cases for source facts, paths, writes, and control flow', function (): void {
    $dynamic = 'CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html';
    $loaded = 'CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html';
    $request = 'CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html';
    $decoded = 'CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html';
    $fixed = 'CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/audit-native.php'], [
        [$dynamic, 8], [$loaded, 9], [$request, 12], [$request, 13], [$decoded, 14],
        [$fixed, 15], [$dynamic, 17], [$dynamic, 20], [$loaded, 23], [$loaded, 27],
    ]);
});

it('preserves audit case scores through native and Laravel package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/audit-native.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/audit-native.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([8, 9, 12, 13, 14, 15, 17, 20, 23, 27])
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 10, true));
    foreach ([50, 75, 90, 90, 90, 20, 50, 50, 75, 75] as $index => $score) {
        expect($messages[$index]['message'])->toContain("Probability: {$score}%.", 'https://cwe.mitre.org/data/definitions/94.html');
    }
})->with(['config/cwe94.neon', 'config/cwe94-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('preserves audit Blade and Laravel scores through package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/audit-blade.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/audit-blade.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([9, 10, 12, 15, 16, 17, 19, 21, 23, 24]);
    foreach ([90, 90, 50, 50, 50, 50, 50, 50, 50, 50] as $index => $score) {
        expect($messages[$index]['message'])->toContain("Probability: {$score}%.");
    }
})->with(['config/cwe94-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('invalidates an ignore annotation when matching load evidence changes the fingerprint', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-94/audit-native.php';
    $expression = 'write';
    $fingerprint = CweFingerprint::make(94, [$file, '::file', $expression, '00']);
    $write = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 20, 'endOffset' => 21, 'line' => 3,
        'expression' => $expression, 'request' => false, 'constant' => false, 'php' => true,
        'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [], 'path' => 'out.php',
    ];
    $load = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 30, 'line' => 4,
        'expression' => 'include', 'request' => false, 'constant' => false, 'php' => false,
        'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [],
        'path' => 'out.php', 'load' => true,
    ];
    $annotation = [
        'cwe' => 94, 'startLine' => 2, 'endLine' => 4, 'file' => $file, 'line' => 2,
        'startOffset' => 20, 'endOffset' => 25, 'fingerprint' => $fingerprint, 'reason' => 'Reviewed write',
    ];
    $withoutLoad = new CollectedDataNode([$file => [
        Cwe94Collector::class => [$write], CweIgnoreCollector::class => [[$annotation]],
    ]], false);
    $withLoad = new CollectedDataNode([$file => [
        Cwe94Collector::class => [$write, $load], CweIgnoreCollector::class => [[$annotation]],
    ]], false);
    $rule = new Cwe94Rule();
    $scope = $this->createStub(Scope::class);
    $errors = $rule->processNode($withLoad, $scope);

    expect($rule->processNode($withoutLoad, $scope))->toBe([])
        ->and(array_map(static fn ($error): string => $error->getIdentifier(), $errors))
        ->toBe(['phpstanCwe.cwe94', 'phpstanCwe.unmatchedAnnotation'])
        ->and($errors[0]->getMetadata()['probability'])->toBe(75)
        ->and($errors[0]->getMetadata()['fingerprint'])->not->toBe($fingerprint);
});

it('reports direct PHP file writes with supported content', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/native.php'], [
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 5],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 6],
        ['CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html', 7],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 8],
        ['CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html', 14],
    ]);
});

it('does not report operations outside CWE-94 scope', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/excluded.php'], [
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 5],
    ]);
});

it('tracks decoded values and preserves request input priority', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/decoded.php'], [
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 12],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 13],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 14],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 15],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 18],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 20],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 21],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 22],
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 23],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 24],
        ['CWE-94: Decoded data is written into PHP code. Do not generate PHP code from decoded data. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 25],
    ]);
});

it('follows assigned PHP code and request input in source order', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/assignments.php'], [
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 7],
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 10],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 13],
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 16],
        ['CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html', 21],
    ]);
});

it('scores writes from later native loads in the same scope', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/load-scoring.php'], [
        ['CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html', 5],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 7],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 10],
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 11],
        ['CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html', 13],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 15],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 19],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 22],
        ['CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html', 23],
        ['CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html', 25],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 28],
    ]);
});

it('validates the probability threshold', function (): void {
    expect(fn () => new Cwe94Rule(-1))->toThrow(InvalidArgumentException::class)
        ->and(fn () => new Cwe94Rule(101))->toThrow(InvalidArgumentException::class)
        ->and(new Cwe94Rule(20))->toBeInstanceOf(Cwe94Rule::class)
        ->and(invade(new Cwe94Rule())->minProbability)->toBe(0);
});

it('filters findings at the configured threshold', function (int $minimum, int $count): void {
    $event = [
        'kind' => 'sink',
        'scope' => '::file',
        'offset' => 1,
        'line' => 3,
        'expression' => "file_put_contents('out.php', '<?php return 1;')",
        'request' => false,
        'constant' => true,
        'php' => true,
        'blade' => false,
        'variables' => [],
        'codeVariables' => [],
        'compiledVariables' => [],
    ];
    $file = __DIR__ . '/../fixtures/CWE-94/native.php';
    $node = new CollectedDataNode([$file => [Cwe94Collector::class => [$event]]], false);
    $errors = (new Cwe94Rule($minimum))->processNode($node, $this->createStub(Scope::class));

    expect($errors)->toHaveCount($count);
    if ($count === 1) {
        expect($errors[0]->getIdentifier())->toBe('phpstanCwe.cwe94')
            ->and($errors[0]->getMetadata()['probability'])->toBe(20)
            ->and($errors[0]->getMetadata()['severity'])->toBe('low')
            ->and($errors[0]->getMetadata()['fingerprint'])->toMatch('/^[a-f0-9]{64}$/');
    }
})->with([[0, 1], [20, 1], [21, 0]]);

it('skips non-sink events and continues to report later sinks', function (): void {
    $file = __DIR__ . '/../fixtures/CWE-94/native.php';
    $events = [
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1, 'variable' => 'code', 'expression' => '$code = "text"', 'request' => false, 'constant' => true, 'php' => false, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => []],
        [
            'kind' => 'sink', 'scope' => '::file', 'offset' => 2, 'line' => 3,
            'expression' => 'file_put_contents("out.php", "<?php return 1;")',
            'request' => false, 'constant' => true,
            'php' => true, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [],
        ],
    ];
    $node = new CollectedDataNode([$file => [Cwe94Collector::class => $events]], false);
    $errors = (new Cwe94Rule())->processNode($node, $this->createStub(Scope::class));

    expect($errors)->toHaveCount(1)
        ->and($errors[0]->getIdentifier())->toBe('phpstanCwe.cwe94');
});

it('suppresses a finding only when its fingerprint matches', function (bool $matches): void {
    $file = __DIR__ . '/../fixtures/CWE-94/native.php';
    $expression = "file_put_contents('out.php', '<?php return 1;')";
    $fingerprint = CweFingerprint::make(94, [$file, '::file', $expression, '01']);
    $event = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 20, 'line' => 3,
        'expression' => $expression, 'request' => false, 'constant' => true,
        'php' => true, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [],
    ];
    $annotation = [
        'cwe' => 94, 'startLine' => 2, 'endLine' => 4, 'file' => $file, 'line' => 2,
        'startOffset' => 20, 'endOffset' => 25,
        'fingerprint' => $matches ? $fingerprint : str_repeat('0', 64),
        'reason' => 'Fixed local code',
    ];
    $node = new CollectedDataNode([$file => [
        Cwe94Collector::class => [$event],
        CweIgnoreCollector::class => [[$annotation]],
    ]], false);
    $errors = (new Cwe94Rule())->processNode($node, $this->createStub(Scope::class));

    expect(array_map(static fn ($error): string => $error->getIdentifier(), $errors))
        ->toBe($matches ? [] : ['phpstanCwe.cwe94', 'phpstanCwe.unmatchedAnnotation']);
})->with([true, false]);

it('preserves and deduplicates all assignment identities in fingerprints', function (): void {
    $rule = new Cwe94Rule();
    $previous = [
        'first' => ['request' => false, 'decoded' => false, 'php' => true, 'blade' => false, 'constant' => false, 'assignments' => ['z', 'same']],
        'second' => ['request' => true, 'decoded' => false, 'php' => false, 'blade' => false, 'constant' => false, 'assignments' => ['same', 'a']],
    ];
    $event = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 3, 'line' => 3,
        'expression' => 'file_put_contents("out.php", $first . $second)',
        'request' => false, 'constant' => false, 'php' => false, 'blade' => false,
        'variables' => ['missing', 'first', 'second'], 'codeVariables' => ['first', 'second'], 'compiledVariables' => [],
    ];
    $facts = invade($rule)->resolveFacts($event, $previous, false);
    expect($facts)->toBe(['request' => true, 'decoded' => false, 'php' => true, 'blade' => false, 'constant' => false, 'assignments' => ['z', 'same', 'a']]);

    $file = __DIR__ . '/../fixtures/CWE-94/native.php';
    $assignments = [
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 1, 'startOffset' => 1, 'variable' => 'first', 'expression' => 'z', 'request' => false, 'constant' => false, 'php' => true, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => []],
        ['kind' => 'assignment', 'scope' => '::file', 'offset' => 2, 'startOffset' => 2, 'variable' => 'second', 'expression' => 'a', 'request' => true, 'constant' => false, 'php' => false, 'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => []],
    ];
    $node = new CollectedDataNode([$file => [Cwe94Collector::class => [...$assignments, $event]]], false);
    $errors = $rule->processNode($node, $this->createStub(Scope::class));
    expect($errors[0]->getMetadata()['fingerprint'])->toBe(
        CweFingerprint::make(94, [$file, '::file', $event['expression'], '10', 'a', 'z']),
    );
});

it('includes source and load evidence in the fingerprint when it changes the finding', function (bool $request, bool $constant, bool $loaded, bool $decoded): void {
    $file = __DIR__ . '/../fixtures/CWE-94/native.php';
    $event = [
        'kind' => 'sink', 'scope' => '::file', 'offset' => 1, 'endOffset' => 2, 'line' => 3,
        'expression' => 'write', 'request' => $request, 'decoded' => $decoded, 'constant' => $constant, 'php' => true,
        'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [], 'path' => 'out.php',
    ];
    $events = [$event];
    if ($loaded) {
        $events[] = [
            'kind' => 'sink', 'scope' => '::file', 'offset' => 3, 'line' => 4,
            'expression' => 'include', 'request' => false, 'constant' => false, 'php' => false,
            'blade' => false, 'variables' => [], 'codeVariables' => [], 'compiledVariables' => [],
            'path' => 'out.php', 'load' => true,
        ];
    }
    $node = new CollectedDataNode([$file => [Cwe94Collector::class => $events]], false);
    $errors = (new Cwe94Rule())->processNode($node, $this->createStub(Scope::class));
    $identity = [$file, '::file', 'write', sprintf('%d%d', $request, $constant)];
    if ($decoded && !$request) {
        $identity[] = 'decoded';
    }
    if ($loaded && !$request && !$decoded && !$constant) {
        $identity[] = 'later-load';
    }

    expect($errors[0]->getMetadata()['fingerprint'])->toBe(CweFingerprint::make(94, $identity));
})->with([
    [false, false, false, false], [false, false, true, false], [true, false, true, false],
    [false, true, true, false], [false, false, true, true], [true, false, true, true],
]);

it('uses the first event after the write and keeps source-order boundaries', function (): void {
    $rule = new Cwe94Rule();
    $sink = ['kind' => 'sink', 'scope' => 'scope', 'offset' => 1, 'endOffset' => 3, 'path' => 'out.php'];
    $load = ['kind' => 'sink', 'scope' => 'scope', 'offset' => 3, 'path' => 'out.php', 'load' => true];
    $laterLoad = [...$load, 'offset' => 4];
    $sameOffsetWrite = ['kind' => 'sink', 'scope' => 'scope', 'offset' => 4, 'path' => 'out.php'];

    expect(invade($rule)->hasLaterLoad($sink, [$load]))->toBeFalse()
        ->and(invade($rule)->hasLaterLoad($sink, [$laterLoad, $sameOffsetWrite]))->toBeTrue();
});

it('loads the native rule through package configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/native.php', true);
    $file = dirname(__DIR__) . '/fixtures/CWE-94/native.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([5, 6, 7, 8, 14])
        ->and(array_column($messages, 'ignorable'))->toBe([true, true, true, true, true])
        ->and($messages[0]['message'])->toContain('Severity: high.', 'Probability: 90%.', 'https://cwe.mitre.org/data/definitions/94.html')
        ->and($messages[0]['tip'])->toContain('@phpstan-ignore phpstanCwe.cwe94.');
})->with(['config/cwe94.neon', 'tests/fixtures/shared/extension.neon']);

it('detects Laravel storage writes and request input only with Laravel support', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/laravel.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/laravel.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe($lines);
    if ($config !== 'config/cwe94.neon') {
        expect(array_column($messages, 'message'))->each->toContain('Probability: 90%.');
    }
})->with([
    ['config/cwe94.neon', [11]],
    ['config/cwe94-laravel.neon', [11, 12, 13, 14, 15]],
    ['tests/fixtures/shared/extension.neon', [11, 12, 13, 14, 15]],
]);

it('tracks persisted Blade compilation without reporting unknown or unused templates', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/blade-compilation.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/blade-compilation.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([12, 13, 14])
        ->and($messages[0]['message'])->toContain('Probability: 90%.')
        ->and($messages[1]['message'])->toContain('Probability: 50%.')
        ->and($messages[2]['message'])->toContain('Probability: 50%.');
})->with(['config/cwe94-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('raises dynamic write confidence only for a later matching load in the same scope', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/load-scoring.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/load-scoring.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe([5, 7, 10, 11, 13, 15, 19, 22, 23, 25, 28]);
    foreach ([75, 50, 50, 90, 20, 50, 50, 50, 75, 75, 50] as $index => $score) {
        expect($messages[$index]['message'])->toContain("Probability: {$score}%.");
    }
})->with(['config/cwe94.neon', 'config/cwe94-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('tracks Blade template copies and rejects unsupported template content', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/blade-edge-cases.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/blade-edge-cases.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe($lines);
    foreach ($messages as $message) {
        expect($message['message'])->toContain('Severity: medium.', 'Probability: 50%.', 'https://cwe.mitre.org/data/definitions/94.html');
    }
})->with([
    ['config/cwe94.neon', []],
    ['config/cwe94-laravel.neon', [11, 12, 13, 27]],
    ['tests/fixtures/shared/extension.neon', [11, 12, 13, 27]],
]);

it('uses Storage load evidence only in the Laravel configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-94/storage-load.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-94/storage-load.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe94',
    ));

    expect(array_column($messages, 'line'))->toBe($lines);
    if ($config !== 'config/cwe94.neon') {
        expect($messages[0]['message'])->toContain('Probability: 75%.')
            ->and($messages[1]['message'])->toContain('Probability: 75%.')
            ->and($messages[4]['message'])->toContain('Probability: 50%.');
    }
})->with([
    ['config/cwe94.neon', [16]],
    ['config/cwe94-laravel.neon', [7, 9, 11, 12, 14, 16, 18, 21, 23, 25, 29]],
    ['tests/fixtures/shared/extension.neon', [7, 9, 11, 12, 14, 16, 18, 21, 23, 25, 29]],
]);
