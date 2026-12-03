<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22LaravelCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe22\Cwe22Rule;

covers(Cwe22Collector::class, Cwe22LaravelCollector::class, Cwe22Rule::class);

it('reports PHP request input at native file operations', function (): void {
    $result = analyseWithConfig('config/cwe22.neon', 'tests/fixtures/CWE-22/php.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-22/php.php';
    $messages = $result['files'][$file]['messages'];

    expect($result['totals']['file_errors'])->toBe(7)
        ->and(array_column($messages, 'line'))->toBe([5, 7, 8, 13, 14, 15, 15])
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 7, 'phpstanCwe.cwe22'))
        ->and(array_column($messages, 'message'))->toBe(array_fill(
            0,
            7,
            'CWE-22: Request input is used in a file path. Select a path from a fixed allow-list, or ensure that the path cannot read a file outside of a fixed directory. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/22.html',
        ))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 7, true));
});

it('reports Laravel request input at Laravel and native file operations', function (): void {
    $result = analyseWithConfig('config/cwe22-laravel.neon', 'tests/fixtures/CWE-22/laravel.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-22/laravel.php';
    $messages = $result['files'][$file]['messages'];

    expect($result['totals']['file_errors'])->toBe(8)
        ->and(array_column($messages, 'line'))->toBe([10, 12, 13, 14, 14, 17, 26, 34])
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 8, 'phpstanCwe.cwe22'))
        ->and(array_column($messages, 'message'))->toBe(array_fill(
            0,
            8,
            'CWE-22: Request input is used in a file path. Select a path from a fixed allow-list, or ensure that the path cannot read a file outside of a fixed directory. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/22.html',
        ))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 8, true));
});

it('keeps the PHP-only configuration separate from Laravel request and facade checks', function (): void {
    $result = analyseWithConfig('config/cwe22.neon', 'tests/fixtures/CWE-22/laravel.php');

    expect($result['totals']['file_errors'])->toBe(0);
});

it('filters reports with the shared minimum probability setting', function (): void {
    $result = analyseWithConfig(
        'tests/fixtures/CWE-22/high-minimum.neon',
        'tests/fixtures/CWE-22/php.php',
    );

    expect($result['totals']['file_errors'])->toBe(0);
});

it('suppresses a route file response without a native unmatched identifier error', function (string $config): void {
    $fixture = tempnam(sys_get_temp_dir(), 'cwe22-annotation-');
    if ($fixture === false) {
        throw new RuntimeException('Cannot create a temporary PHP fixture.');
    }

    $code = <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;

Route::get('files/{file}', function ($file) {
    if (!file_exists($file)) {
        abort(404);
    }
    return response()->file($file);
})->where('file', '.*')->middleware('web');
PHP;

    try {
        file_put_contents($fixture, $code);
        $baseline = analyseWithConfig($config, $fixture, true);
        $messages = array_values($baseline['files'])[0]['messages'];
        expect($messages)->toHaveCount(1)
            ->and($messages[0]['identifier'])->toBe('phpstanCwe.cwe22');
        preg_match('/Fingerprint: ([a-f0-9]{64})\./', $messages[0]['message'], $matches);
        expect($matches)->toHaveCount(2);

        $annotation = '// @phpstan-ignore phpstanCwe.cwe22.' . $matches[1] . ' (test ignore annotation)';
        $annotatedCode = str_replace(
            '    return response()->file($file);',
            "    $annotation\n    return response()->file(\$file);",
            $code,
        );
        file_put_contents($fixture, $annotatedCode);
        $ignored = analyseWithConfig($config, $fixture, true);
        expect($ignored['totals']['file_errors'])->toBe(0)
            ->and($ignored['files'])->toBe([]);
    } finally {
        unlink($fixture);
    }
})->with(['config/cwe22-laravel.neon', 'tests/fixtures/shared/extension.neon']);
