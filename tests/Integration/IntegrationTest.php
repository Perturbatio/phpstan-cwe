<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Blade\AnalysedFileCollector;
use Perturbatio\PhpstanCwe\Blade\BladeTemplateScanner;
use Perturbatio\PhpstanCwe\CweReport;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreSet;
use Perturbatio\PhpstanCwe\Ignore\ExpressionText;
use Perturbatio\PhpstanCwe\RequestInput;
use Perturbatio\PhpstanCwe\Rules\Cwe79\Cwe79BladeRule;
use Perturbatio\PhpstanCwe\Rules\Cwe79\Cwe79Rule;
use Perturbatio\PhpstanCwe\Rules\Cwe78\Cwe78Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe78\Cwe78Rule;
use Perturbatio\PhpstanCwe\Rules\Cwe95\Cwe95Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe95\Cwe95Rule;
use Perturbatio\PhpstanCwe\Rules\Cwe89\Cwe89LaravelCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe89\Cwe89Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe89\Cwe89Rule;

// These tests check the package in a separate PHPStan process.
// Pest does not collect coverage from that process.
covers(
    AnalysedFileCollector::class,
    BladeTemplateScanner::class,
    CweReport::class,
    RequestInput::class,
    Cwe79BladeRule::class,
    Cwe79Rule::class,
    Cwe78Collector::class,
    Cwe78Rule::class,
    Cwe95Collector::class,
    CweFingerprint::class,
    CweIgnoreCollector::class,
    CweIgnoreSet::class,
    ExpressionText::class,
    Cwe95Rule::class,
    Cwe89LaravelCollector::class,
    Cwe89Collector::class,
    Cwe89Rule::class,
);

it('loads the Laravel authentication rule with each package configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/laravel.php');
    $messages = withoutCwe352Reports(array_values($result['files'])[0]['messages']);

    expect($messages)->toHaveCount(1)
        ->and($messages[0]['identifier'])->toBe('phpstanCwe.cwe306')
        ->and($messages[0]['line'])->toBe(27)
        ->and($messages[0]['ignorable'])->toBeTrue()
        ->and($messages[0]['message'])->toContain(
            'critical operation eraseAccounts',
            'Severity: high.',
            'Probability: 100%.',
            'https://cwe.mitre.org/data/definitions/306.html',
        );
})->with(['tests/fixtures/CWE-306/laravel.neon', 'tests/fixtures/CWE-306/extension.neon']);

it('reports controller group routes through both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/controller-groups.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-306/controller-groups.php';
    $messages = withoutCwe352Reports($result['files'][$file]['messages']);

    expect($messages)->toHaveCount(5)
        ->and(array_column($messages, 'line'))->toBe([23, 26, 31, 35, 36])
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 5, 'phpstanCwe.cwe306'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 5, true))
        ->and(array_column($messages, 'message'))->toBe(array_map(
            fn (string $operation): string => 'CWE-306: A Laravel route reaches critical operation ' . $operation
                . ' without a supported authentication control. Severity: high. Probability: 100%. https://cwe.mitre.org/data/definitions/306.html',
            ['App\Http\Controllers\UserController::delete', 'App\Http\Controllers\UserController::delete', 'App\Http\Controllers\UserController::delete', 'App\Http\Controllers\UserController::delete', 'eraseAccounts'],
        ));
})->with(['tests/fixtures/CWE-306/laravel.neon', 'tests/fixtures/CWE-306/extension.neon']);

it('loads critical operation patterns with each package configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/controller.php');
    $messages = withoutCwe352Reports(array_values($result['files'])[0]['messages']);

    expect($messages)->toHaveCount(1)
        ->and($messages[0]['identifier'])->toBe('phpstanCwe.cwe306')
        ->and($messages[0]['message'])->toContain('critical operation App\Http\Controllers\UserController::delete')
        ->and($messages[0]['line'])->toBe(37);
})->with([
    'tests/fixtures/CWE-306/patterns-laravel.neon',
    'tests/fixtures/CWE-306/patterns-extension.neon',
]);

it('matches recursive model patterns and exclusions through both configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/globs.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-306/globs.php';
    $messages = withoutCwe352Reports($result['files'][$file]['messages']);

    expect($messages)->toHaveCount(2)
        ->and(array_column($messages, 'line'))->toBe([48, 51])
        ->and(array_column($messages, 'identifier'))->toBe(['phpstanCwe.cwe306', 'phpstanCwe.cwe306'])
        ->and(array_column($messages, 'ignorable'))->toBe([true, true])
        ->and(array_column($messages, 'message'))->toBe(array_map(
            fn (string $operation): string => 'CWE-306: A Laravel route reaches critical operation ' . $operation
                . ' without a supported authentication control. Severity: high. Probability: 100%. https://cwe.mitre.org/data/definitions/306.html',
            ['App\Models\User::delete', 'App\Models\Admin\User::delete'],
        ));
})->with([
    'tests/fixtures/CWE-306/patterns-laravel.neon',
    'tests/fixtures/CWE-306/patterns-extension.neon',
]);

it('resolves real builder and factory chains with optional Larastan', function (string $config, bool $larastan): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/chained.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-306/chained.php';
    $messages = withoutCwe352Reports($result['files'][$file]['messages']);
    $operations = [
        'Illuminate\Database\Eloquent\Builder::delete',
        'Illuminate\Database\Query\Builder::delete',
        'App\Services\Action::execute',
        'Illuminate\Database\Query\Builder::delete',
        'Illuminate\Database\Eloquent\Builder::delete',
    ];
    if ($larastan) {
        array_unshift($operations, 'Illuminate\Database\Eloquent\Builder::delete');
    }

    expect($messages)->toHaveCount(count($operations))
        ->and(array_column($messages, 'line'))->toBe($larastan ? [49, 52, 55, 58, 67, 79] : [52, 55, 58, 67, 79])
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($operations), 'phpstanCwe.cwe306'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($operations), true))
        ->and(array_column($messages, 'message'))->toBe(array_map(
            fn (string $operation): string => 'CWE-306: A Laravel route reaches critical operation ' . $operation
                . ' without a supported authentication control. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/306.html',
            $operations,
        ));
})->with([
    ['tests/fixtures/CWE-306/chained-laravel.neon', false],
    ['tests/fixtures/CWE-306/chained-extension.neon', false],
    ['tests/fixtures/CWE-306/chained-larastan.neon', true],
    ['tests/fixtures/CWE-306/chained-larastan-extension.neon', true],
]);

it('does not use a model pattern as a builder operation alias', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-306/chained-model-only.neon', 'tests/fixtures/CWE-306/chained.php');
    expect($result['totals']['file_errors'])->toBe(0);
});

it('reports the default empty CWE-306 configuration through PHPStan', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/laravel.php');
    $messages = withoutCwe352Reports(array_merge(...array_column(array_values($result['files']), 'messages')));

    expect($messages)->toHaveCount(1)
        ->and($messages[0]['identifier'])->toBe('phpstanCwe.cwe306Configuration')
        ->and($messages[0]['message'])->toBe('CWE-306 is enabled, but no critical operations are configured. Set phpstanCwe.cwe306CriticalOperations to the functions or methods that require authentication.');
})->with(['config/cwe306-laravel.neon', 'extension.neon']);

it('reports a critical DELETE controller action without authentication middleware', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/controller.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-306/controller.php';

    $messages = withoutCwe352Reports($result['files'][$file]['messages']);
    expect(array_keys($result['files']))->toBe([$file])
        ->and($messages)->toHaveCount(1)
        ->and($messages[0])->toMatchArray([
            'message' => 'CWE-306: A Laravel route reaches critical operation App\Http\Controllers\UserController::delete without a supported authentication control. Severity: high. Probability: 100%. https://cwe.mitre.org/data/definitions/306.html',
            'line' => 37,
            'ignorable' => true,
            'identifier' => 'phpstanCwe.cwe306',
        ]);
})->with(['tests/fixtures/CWE-306/laravel.neon', 'tests/fixtures/CWE-306/extension.neon']);

it('reports invalid package annotations and keeps the Laravel authentication findings', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-306/laravel.neon', 'tests/fixtures/CWE-306/ignore.php');
    $messages = array_values($result['files'])[0]['messages'];
    $identifiers = array_column($messages, 'identifier');

    expect(array_count_values($identifiers))->toEqual([
        'phpstanCwe.unmatchedAnnotation' => 2,
        'phpstanCwe.ignoreReason' => 2,
        'phpstanCwe.cwe306' => 3,
        'phpstanCwe.annotationFingerprint' => 1,
    ]);
});

it('detects local object calls through both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-306/local-objects.php');
    $messages = withoutCwe352Reports(array_values($result['files'])[0]['messages']);
    expect($messages)->toHaveCount(3)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 3, 'phpstanCwe.cwe306'))
        ->and(array_column($messages, 'line'))->toBe([33, 43, 48])
        ->and(array_column($messages, 'ignorable'))->toBe([true, true, true])
        ->and(array_column($messages, 'message'))->toBe(array_fill(0, 3, 'CWE-306: A Laravel route reaches critical operation App\Http\Controllers\UserController::delete without a supported authentication control. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/306.html'))
        ->and($messages[0]['ignorable'])->toBeTrue()
        ->and($messages[0]['message'])->toContain('App\Http\Controllers\UserController::delete', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/306.html');
})->with(['tests/fixtures/CWE-306/laravel.neon', 'tests/fixtures/CWE-306/extension.neon']);

it('loads both rules with identifiers and MITRE links', function (): void {
    $result = analyseWithConfig('tests/fixtures/shared/extension.neon');
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(2)
        ->and(array_column($messages, 'identifier'))->toBe(['phpstanCwe.cwe79', 'phpstanCwe.cwe89'])
        ->and(array_column($messages, 'line'))->toBe([3, 5])
        ->and($messages[0]['message'])->toContain(
            'Severity: high.',
            'Probability: 80%.',
            'https://cwe.mitre.org/data/definitions/79.html'
        )
        ->and($messages[1]['message'])->toContain(
            'Severity: high.',
            'Probability: 80%.',
            'https://cwe.mitre.org/data/definitions/89.html'
        )
        ->and(array_column($messages, 'ignorable'))->toBe([true, true]);
});

it('loads a single rule when selected', function (): void {
    $result = analyseWithConfig('config/cwe78.neon', 'tests/fixtures/CWE-78/cwe78.php');
    expect(array_unique(array_column(array_values($result['files'])[0]['messages'], 'identifier')))
        ->toBe(['phpstanCwe.cwe78']);

    $result = analyseWithConfig('config/cwe79.neon');
    $messages = array_values($result['files'])[0]['messages'];

    expect(array_column($messages, 'identifier'))->toBe(['phpstanCwe.cwe79']);

    $result = analyseWithConfig('config/cwe89.neon');
    $messages = array_values($result['files'])[0]['messages'];

    expect(array_column($messages, 'identifier'))->toBe(['phpstanCwe.cwe89']);
});

it('loads the CWE-95 rule from its PHP configuration and the full extension', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-95/cwe95.php', true);
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(6)
    ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 6, 'phpstanCwe.cwe95'))
    ->and(array_column($messages, 'line'))->toBe([5, 7, 8, 10, 13, 15])
    ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 6, true))
    ->and($messages[0]['message'])->toContain(
        'Severity: high.',
        'Probability: 95%.',
        'Fingerprint: ',
        'https://cwe.mitre.org/data/definitions/95.html',
    );
})->with([
    'config/cwe95.neon',
    'tests/fixtures/shared/extension.neon',
]);

it('loads Laravel request input from the CWE-95 Laravel configuration', function (): void {
    $result = analyseWithConfig('config/cwe95-laravel.neon', 'tests/fixtures/CWE-95/laravel.php', true);
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(2)
    ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 2, 'phpstanCwe.cwe95'))
    ->and(array_column($messages, 'line'))->toBe([7, 9])
    ->and(array_column($messages, 'message')[0])->toContain('Probability: 95%.')
    ->and(array_column($messages, 'message')[1])->toContain('Probability: 90%.');
});

it('loads the CWE-470 class selection rule from each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/class-instantiation.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/class-instantiation.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [7, 10, 21, 23]],
    ['config/cwe470-laravel.neon', [7, 10, 16, 18, 21, 23, 27]],
    ['tests/fixtures/shared/extension.neon', [7, 10, 16, 18, 21, 23, 27]],
]);

it('recognises fixed CWE-470 maps in each configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/fixed-maps.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/fixed-maps.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe([16, 20, 24, 30]);
})->with(['config/cwe470.neon', 'config/cwe470-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('reports CWE-470 variable function targets in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/function-targets.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/function-targets.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('function to call', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [9, 16, 19, 27, 39, 47]],
    ['config/cwe470-laravel.neon', [9, 16, 19, 21, 27, 38, 39, 47]],
    ['tests/fixtures/shared/extension.neon', [9, 16, 19, 21, 27, 38, 39, 47]],
]);

it('reports CWE-470 dynamic method targets in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/method-targets.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/method-targets.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('object method', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [11, 12, 13, 20, 21, 21, 22, 32, 40, 54, 60, 61, 67, 67, 73, 76, 78]],
    ['config/cwe470-laravel.neon', [11, 12, 13, 18, 20, 21, 21, 22, 32, 40, 54, 57, 58, 60, 61, 67, 67, 73, 76, 78]],
    ['tests/fixtures/shared/extension.neon', [11, 12, 13, 18, 20, 21, 21, 22, 32, 40, 54, 57, 58, 60, 61, 67, 67, 73, 76, 78]],
]);

it('recognises CWE-470 method maps and follows resolved calls in each configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/method-maps-and-flow.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/method-maps-and-flow.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe([11, 16, 21, 41, 43, 46, 51, 61, 63, 79, 83])
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 11, true))
        ->and($messages[0]['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with(['config/cwe470.neon', 'config/cwe470-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('checks CWE-470 callback helpers in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/callback-targets.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/callback-targets.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('callback', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [13, 14, 15, 16, 17, 17, 18, 24, 32, 33, 39, 46, 49, 52, 53, 55, 56, 57]],
    ['config/cwe470-laravel.neon', [13, 14, 15, 16, 17, 17, 18, 20, 24, 32, 33, 39, 46, 49, 52, 53, 55, 56, 57]],
    ['tests/fixtures/shared/extension.neon', [13, 14, 15, 16, 17, 17, 18, 20, 24, 32, 33, 39, 46, 49, 52, 53, 55, 56, 57]],
]);

it('checks unpacked CWE-470 callback selectors in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/callback-unpacking.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/callback-unpacking.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('callback', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [9, 10, 11, 11, 12, 17, 19, 20, 28]],
    ['config/cwe470-laravel.neon', [9, 10, 11, 11, 12, 13, 17, 19, 20, 28]],
    ['tests/fixtures/shared/extension.neon', [9, 10, 11, 11, 12, 13, 17, 19, 20, 28]],
]);

it('reports uncertain CWE-470 callback arrays in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/callback-uncertain-unpacking.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/callback-uncertain-unpacking.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('may select a callback', 'Severity: high.', 'Probability: 50%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [12, 14]],
    ['config/cwe470-laravel.neon', [12, 14, 19]],
    ['tests/fixtures/shared/extension.neon', [12, 14, 19]],
]);

it('follows CWE-470 callback helper arguments in each configuration', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/callback-flow.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/callback-flow.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe([9, 19, 31])
        ->and(array_column($messages, 'ignorable'))->toBe([true, true, true])
        ->and($messages[0]['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with(['config/cwe470.neon', 'config/cwe470-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('reports CWE-470 reflection targets in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/reflection.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/reflection.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('for reflection', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [12, 14, 15, 16, 19, 19, 22, 23, 27, 28, 30, 42, 50, 61, 62, 89, 89, 90, 91, 92, 92, 93, 93, 93, 94, 95]],
    ['config/cwe470-laravel.neon', [12, 14, 15, 16, 19, 19, 22, 23, 27, 28, 30, 34, 35, 42, 50, 61, 62, 89, 89, 90, 91, 92, 92, 93, 93, 93, 94, 95]],
    ['tests/fixtures/shared/extension.neon', [12, 14, 15, 16, 19, 19, 22, 23, 27, 28, 30, 34, 35, 42, 50, 61, 62, 89, 89, 90, 91, 92, 92, 93, 93, 93, 94, 95]],
]);

it('reports possible CWE-470 autoloading in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/class-lookup.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/class-lookup.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('may trigger autoloading', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [12, 13, 17, 18, 20, 22, 23, 25, 39]],
    ['config/cwe470-laravel.neon', [12, 13, 17, 18, 20, 22, 23, 25, 27, 39]],
    ['tests/fixtures/shared/extension.neon', [12, 13, 17, 18, 20, 22, 23, 25, 27, 39]],
]);

it('reports reflection property and parameter class lookups in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/reflection-lookup.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/reflection-lookup.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true))
        ->and($messages[0]['message'])->toContain('for reflection', 'may trigger autoloading', 'Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/470.html');
})->with([
    ['config/cwe470.neon', [12, 13, 14, 15, 31, 38]],
    ['config/cwe470-laravel.neon', [12, 13, 14, 15, 16, 17, 31, 38]],
    ['tests/fixtures/shared/extension.neon', [12, 13, 14, 15, 16, 17, 31, 38]],
]);

it('tracks CWE-470 cross-scope input in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/cross-scope.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/cross-scope.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
})->with([
    ['config/cwe470.neon', [8, 13, 21, 25]],
    ['config/cwe470-laravel.neon', [8, 13, 18, 21, 25]],
    ['tests/fixtures/shared/extension.neon', [8, 13, 18, 21, 25]],
]);

it('tracks CWE-470 unpacked arguments in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/unpacking.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/unpacking.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
})->with([
    ['config/cwe470.neon', [9]],
    ['config/cwe470-laravel.neon', [9, 13]],
    ['tests/fixtures/shared/extension.neon', [9, 13]],
]);

it('tracks CWE-470 named function calls in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/named-functions.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/named-functions.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
})->with([
    ['config/cwe470.neon', [18, 39, 56, 74, 83, 118]],
    ['config/cwe470-laravel.neon', [18, 29, 39, 56, 74, 83, 118]],
    ['tests/fixtures/shared/extension.neon', [18, 29, 39, 56, 74, 83, 118]],
]);

it('tracks CWE-470 method and closure calls in each configuration', function (string $config, array $lines): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-470/callable-flow.php', true);
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-470/callable-flow.php';
    $messages = array_values(array_filter(
        $result['files'][$file]['messages'] ?? [],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe470',
    ));

    expect($result['errors'])->toBe([])
        ->and(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
})->with([
    ['config/cwe470.neon', [11, 16, 42]],
    ['config/cwe470-laravel.neon', [11, 16, 27, 42, 54]],
    ['tests/fixtures/shared/extension.neon', [11, 16, 27, 42, 54]],
]);

it('reports a stale CWE-95 fingerprint annotation', function (): void {
    $result = analyseWithConfig('config/cwe95.neon', 'tests/fixtures/CWE-95/stale-ignore.php', true);
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(1)
    ->and(array_column($messages, 'identifier'))->toBe([
        'phpstanCwe.unmatchedAnnotation',
    ])
    ->and(array_column($messages, 'line'))->toBe([5]);
});

it('keeps closure fingerprints and ratings stable across PHPStan runs', function (string $config): void {
    $first = analyseWithConfig($config, 'tests/fixtures/CWE-95/closures.php', true);
    $messages = array_values(array_filter(
        array_values($first['files'])[0]['messages'],
        static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe95',
    ));

    expect(array_column($messages, 'line'))->toBe([7, 9, 13, 18, 21, 24, 26, 29]);
    foreach ([95, 90, 60, 60, 60, 90, 60, 90] as $index => $probability) {
        expect($messages[$index]['message'])->toContain("Probability: {$probability}%.");
    }
    expect(array_unique(array_column($messages, 'message')))->toHaveCount(7);
    expect($messages[7]['message'])->toBe($messages[5]['message']);

    for ($run = 0; $run < 2; $run++) {
        $next = analyseWithConfig($config, 'tests/fixtures/CWE-95/closures.php', true);
        expect($next)->toBe($first);
    }
})->with(['config/cwe95-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('keeps closure annotations valid after comments and blank lines change', function (string $config): void {
    $fixture = tempnam(sys_get_temp_dir(), 'phpstan-cwe95-');
    if ($fixture === false) {
        throw new RuntimeException('Cannot create a temporary PHP fixture.');
    }

    try {
        $code = file_get_contents(__DIR__ . '/../fixtures/CWE-95/closures.php');
        file_put_contents($fixture, $code);
        $first = analyseWithConfig($config, $fixture, true);
        $messages = array_values(array_filter(
            array_values($first['files'])[0]['messages'],
            static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe95',
        ));
        expect($messages)->toHaveCount(8)
            ->and(analyseWithConfig($config, $fixture, true))->toBe($first);

        $withIgnores = str_replace(
            ["    eval(request('code_2'));", '    eval($code); // Report: Assigned'],
            [
                '    ' . substr($messages[0]['tip'], strpos($messages[0]['tip'], '// @phpstan-ignore')) . "\n    eval(request('code_2'));",
                '    ' . substr($messages[1]['tip'], strpos($messages[1]['tip'], '// @phpstan-ignore')) . "\n    eval(\$code); // Report: Assigned",
            ],
            $code,
        );
        $withIgnores = str_replace('(<reason>)', '(Reviewed local code)', $withIgnores);
        $withIgnores = str_replace("<?php\n", "<?php\n\n// Extra review comment.\n\n", $withIgnores);
        file_put_contents($fixture, $withIgnores);

        $ignored = analyseWithConfig($config, $fixture, true);
        $remaining = array_values($ignored['files'])[0]['messages'];
        expect(array_column($remaining, 'identifier'))->not->toContain('phpstanCwe.unmatchedAnnotation');
        $remainingFindings = array_values(array_filter(
            $remaining,
            static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe95',
        ));
        expect(array_column($remainingFindings, 'message'))->toBe(array_column(array_slice($messages, 2), 'message'))
            ->and(analyseWithConfig($config, $fixture, true))->toBe($ignored);

        file_put_contents($fixture, str_replace("\$request->input('code')", "\$request->input('changed')", $withIgnores));
        $changed = analyseWithConfig($config, $fixture, true);
        expect(array_column(array_values($changed['files'])[0]['messages'], 'identifier'))
            ->toContain('phpstanCwe.unmatchedAnnotation', 'phpstanCwe.cwe95');
    } finally {
        unlink($fixture);
    }
})->with(['config/cwe95-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('reports missing CWE-95 annotation reasons and shows a copyable annotation tip', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-95/missing-ignore-reason.php', true);
    $messages = array_values($result['files'])[0]['messages'];
    $reasonErrors = array_values(array_filter($messages, static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.ignoreReason'));
    $findings = array_values(array_filter($messages, static fn (array $message): bool => $message['identifier'] === 'phpstanCwe.cwe95'));

    expect(array_column($messages, 'identifier'))->not->toContain('ignore.parseError')
        ->and($reasonErrors)->toHaveCount(1)
        ->and($reasonErrors[0]['message'])->toBe('CWE-95 ignore annotation requires a reason with at least two words.')
        ->and($reasonErrors[0]['line'])->toBe(5)
        ->and($findings)->toHaveCount(1)
        ->and($findings[0]['line'])->toBe(6);

    preg_match('/Fingerprint: ([a-f0-9]{64})\./', $findings[0]['message'], $matches);

    expect($matches)->toHaveCount(2)
        ->and($findings[0]['tip'])->toContain(
            'Only ignore this finding if you have checked that the evaluated code is safe.',
            sprintf('// @phpstan-ignore phpstanCwe.cwe95.%s (<reason>)', $matches[1]),
        );
})->with(['config/cwe95.neon', 'tests/fixtures/shared/extension.neon']);

it('checks Laravel request input at HTML output with both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/laravel.php');
    $messages = array_values($result['files'])[0]['messages'];
    $expectedLines = [52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 67, 68, 73, 74, 85, 94, 100];
    $expectedMessage = 'CWE-79: Request input is sent to HTML without an HTML escape call. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/79.html';

    expect($result['totals']['file_errors'])->toBe(count($expectedLines))
        ->and(array_keys($result['files']))->toBe([dirname(__DIR__, 2) . '/tests/fixtures/CWE-79/laravel.php'])
        ->and(array_column($messages, 'line'))->toBe($expectedLines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($expectedLines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'message'))->toBe(array_fill(0, count($expectedLines), $expectedMessage))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($expectedLines), true));
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('tracks assigned HTML input with both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/assignments.php');
    $messages = array_values($result['files'])[0]['messages'];
    $expectedLines = [6, 8, 11, 13, 15, 19, 29, 31, 34, 39, 52, 65, 71, 73];

    expect(array_column($messages, 'line'))->toBe($expectedLines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($expectedLines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($expectedLines), true));
    foreach ($messages as $message) {
        expect($message['message'])->toContain(
            'Severity: high.',
            'Probability: 80%.',
            'https://cwe.mitre.org/data/definitions/79.html',
        );
    }
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('isolates closure-local HTML findings with both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/closures.php', true);
    $messages = array_values($result['files'])[0]['messages'];
    $expectedLines = [8, 13, 17, 20, 29, 30, 33];

    expect(array_column($messages, 'line'))->toBe($expectedLines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($expectedLines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($expectedLines), true))
        ->and($messages[2]['message'])->not->toBe($messages[3]['message'])
        ->and(analyseWithConfig($config, 'tests/fixtures/CWE-79/closures.php', true))->toBe($result);
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('reports directly invoked anonymous return values through both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/immediate-calls.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-79/immediate-calls.php';
    $messages = $result['files'][$file]['messages'];
    $lines = [4, 5, 9, 29, 33, 34, 39];

    expect(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($lines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
    foreach ($messages as $message) {
        expect($message['message'])->toContain(
            'Severity: high.',
            'Probability: 80%.',
            'https://cwe.mitre.org/data/definitions/79.html',
        );
    }
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('tracks arrow callbacks and explicit HTML escaping with both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/callable-output.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-79/callable-output.php';
    $messages = $result['files'][$file]['messages'];
    $lines = [3, 7, 9, 17, 24, 26, 27, 30, 33, 41, 44, 45];

    expect(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($lines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
    foreach ($messages as $message) {
        expect($message['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/79.html');
    }
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('checks HTML and unsupported output contexts with both package configurations', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-79/output-contexts.php');
    $file = dirname(__DIR__, 2) . '/tests/fixtures/CWE-79/output-contexts.php';
    $messages = $result['files'][$file]['messages'];
    $lines = [3, 6, 10, 15, 16];

    expect(array_column($messages, 'line'))->toBe($lines)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, count($lines), 'phpstanCwe.cwe79'))
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, count($lines), true));
    foreach ($messages as $message) {
        expect($message['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/79.html');
    }
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('keeps CWE-79 closure annotations valid after comments and blank lines change', function (string $config): void {
    $fixture = tempnam(sys_get_temp_dir(), 'phpstan-cwe79-');
    if ($fixture === false) {
        throw new RuntimeException('Cannot create a temporary PHP fixture.');
    }

    try {
        $code = file_get_contents(__DIR__ . '/../fixtures/CWE-79/closures.php');
        file_put_contents($fixture, $code);
        $first = analyseWithConfig($config, $fixture, true);
        $messages = array_values($first['files'])[0]['messages'];
        expect($messages)->toHaveCount(7);

        $annotation = substr($messages[0]['tip'], strpos($messages[0]['tip'], '// @phpstan-ignore'));
        $annotation = str_replace('(<reason>)', '(Reviewed local output)', $annotation);
        $updated = str_replace('    echo $copy; // Report: Closure-local input reaches output.', "    $annotation\n    echo \$copy; // Report: Closure-local input reaches output.", $code);
        $updated = str_replace("<?php\n", "<?php\n\n// Review comment.\n\n", $updated);
        file_put_contents($fixture, $updated);

        $ignored = analyseWithConfig($config, $fixture, true);
        $remaining = array_values($ignored['files'])[0]['messages'];
        expect(array_column($remaining, 'identifier'))->toBe(array_fill(0, 6, 'phpstanCwe.cwe79'))
            ->and(array_column($remaining, 'message'))->toBe(array_column(array_slice($messages, 1), 'message'));
    } finally {
        unlink($fixture);
    }
})->with(['config/cwe79.neon', 'tests/fixtures/shared/extension.neon']);

it('reports command sinks with context-based ratings and source lines', function (): void {
    $result = analyseWithConfig('config/cwe78.neon', 'tests/fixtures/CWE-78/cwe78.php');
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(12)
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 12, 'phpstanCwe.cwe78'))
        ->and(array_column($messages, 'line'))->toBe([5, 6, 8, 11, 12, 13, 14, 15, 16, 17, 19, 20])
        ->and(array_column($messages, 'ignorable'))->toBe(array_fill(0, 12, true))
        ->and($messages[0]['message'])->toContain('Severity: very high.', 'Probability: 95%.', 'https://cwe.mitre.org/data/definitions/78.html')
        ->and($messages[1]['message'])->toContain('Severity: high.', 'Probability: 80%.', 'https://cwe.mitre.org/data/definitions/78.html')
        ->and(array_column($messages, 'message'))->toBe([
            'CWE-78: Request input is used as the full command. Use a fixed executable and safe arguments. Severity: very high. Probability: 95%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input changes an argument in a command with known text. Escape each argument or use a safe argument array. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input reaches a command through a local assignment. Check the command and its arguments. Severity: medium. Probability: 60%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input reaches a command through a local assignment. Check the command and its arguments. Severity: medium. Probability: 60%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Review this command for external input and unsafe command arguments. Severity: low. Probability: 50%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Review this command for external input and unsafe command arguments. Severity: low. Probability: 50%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input changes an argument in a command with known text. Escape each argument or use a safe argument array. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input changes an argument in a command with known text. Escape each argument or use a safe argument array. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input changes an argument in a command with known text. Escape each argument or use a safe argument array. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Review this command for external input and unsafe command arguments. Severity: low. Probability: 50%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input reaches a command through a local assignment. Check the command and its arguments. Severity: medium. Probability: 60%. https://cwe.mitre.org/data/definitions/78.html',
            'CWE-78: Request input is used as the full command. Use a fixed executable and safe arguments. Severity: very high. Probability: 95%. https://cwe.mitre.org/data/definitions/78.html',
        ]);
});

it('filters CWE-78 findings below the configured probability', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-78/filtered.neon', 'tests/fixtures/CWE-78/cwe78.php');
    $messages = array_values($result['files'])[0]['messages'];

    expect($result['totals']['file_errors'])->toBe(2)
        ->and(array_column($messages, 'identifier'))->toBe(['phpstanCwe.cwe78', 'phpstanCwe.cwe78'])
        ->and(array_column($messages, 'line'))->toBe([5, 20])
        ->and(array_column($messages, 'message'))->each->toContain('Probability: 95%.');
});

it('loads Laravel request command checks without duplicate reports', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-78/laravel.php');
    $messages = array_values($result['files'])[0]['messages'];
    $expectedRatings = [
        52 => ['very high', 95],
        53 => ['high', 80],
        54 => ['very high', 95],
        55 => ['very high', 95],
        56 => ['very high', 95],
        57 => ['very high', 95],
        58 => ['very high', 95],
        60 => ['medium', 60],
        61 => ['low', 50],
        62 => ['low', 50],
        63 => ['low', 50],
        64 => ['very high', 95],
        66 => ['low', 50],
        67 => ['low', 50],
        68 => ['very high', 95],
        69 => ['high', 80],
        76 => ['very high', 95],
        77 => ['very high', 95],
        87 => ['low', 50],
        88 => ['very high', 95],
    ];

    expect($result['totals']['file_errors'])->toBe(count($expectedRatings))
        ->and(array_keys($result['files']))->toBe([dirname(__DIR__, 2) . '/tests/fixtures/CWE-78/laravel.php'])
        ->and(array_column($messages, 'line'))->toBe(array_keys($expectedRatings));

    foreach ($messages as $message) {
        [$severity, $probability] = $expectedRatings[$message['line']];
        expect($message['identifier'])->toBe('phpstanCwe.cwe78')
            ->and($message['ignorable'])->toBeTrue()
            ->and($message['message'])->toContain(
                'Severity: ' . $severity . '.',
                'Probability: ' . $probability . '%.',
                'https://cwe.mitre.org/data/definitions/78.html',
            );
    }
})->with(['config/cwe78-laravel.neon', 'tests/fixtures/shared/extension.neon']);

it('keeps the base command configuration independent of Laravel request sources', function (): void {
    $result = analyseWithConfig('config/cwe78.neon', 'tests/fixtures/CWE-78/laravel.php');
    $messages = array_values($result['files'])[0]['messages'];

    expect($messages)->toHaveCount(20)
        ->and(array_column($messages, 'message'))->each->toContain('Severity: low.', 'Probability: 50%.');
});

it('keeps Laravel findings at the minimum score and filters weaker findings', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-78/laravel-filtered.neon', 'tests/fixtures/CWE-78/laravel.php');
    $messages = array_values($result['files'])[0]['messages'];

    expect(array_column($messages, 'line'))->toBe([52, 53, 54, 55, 56, 57, 58, 64, 68, 69, 76, 77, 88])
        ->and($messages[1]['message'])->toContain('Probability: 80%.')
        ->and($messages[0]['message'])->toContain('Probability: 95%.');
});

it('reports a CWE-78 annotation that does not match a finding or has a short reason', function (): void {
    $result = analyseWithConfig('config/cwe78.neon', 'tests/fixtures/CWE-78/ignore.php');
    $messages = array_values($result['files'])[0]['messages'];
    $reports = array_values(array_filter($messages, static fn (array $message): bool => $message['identifier'] !== 'phpstanCwe.cwe78'));

    expect(array_column($reports, 'identifier'))->toBe(['phpstanCwe.unmatchedAnnotation', 'phpstanCwe.ignoreReason', 'phpstanCwe.unmatchedAnnotation'])
        ->and($reports[1]['message'])->toBe('CWE-78 ignore annotation requires a reason with at least two words.')
        ->and(array_column($reports, 'line'))->toBe([3, 3, 6]);
});

it('loads the Laravel SQL rule from its public configuration', function (): void {
    $result = analyseWithConfig('config/cwe89-laravel.neon', 'tests/fixtures/CWE-89/laravel.php');
    $messages = array_values($result['files'])[0]['messages'];
    $expectedRequestMessage = 'CWE-89: Request input is used in Laravel raw SQL. Use a bound parameter. Severity: high. Probability: 80%. https://cwe.mitre.org/data/definitions/89.html';
    $expectedUnknownMessage = 'CWE-89: Warning: The source of a dynamic value in Laravel raw SQL is unknown. Use a bound parameter. Severity: high. Probability: 45%. https://cwe.mitre.org/data/definitions/89.html';
    // These message positions start at zero. Each one needs the warning
    // for an unknown source, not the message for known request input.
    $unknownSourceMessageIndices = [11, 12, 17, 18, 19, 20, 23, 24, 25, 26, 27];

    // List report lines only. A report on a protected example fails this test.
    $expectedReportLines = [
        121, 122, 123, 124, 125,
        126, 127, 128, 129, 132,
        133, 135, 136, 142, 144,
        146, 148, 152, 153, 157,
        158, 229, 230, 231, 232,
        233, 235, 241,
    ];
    expect($result['totals']['file_errors'])->toBe(28)
        ->and(array_keys($result['files']))
        ->toBe([dirname(__DIR__, 2).'/tests/fixtures/CWE-89/laravel.php'])
        ->and(array_unique(array_column($messages, 'identifier')))
        ->toBe(['phpstanCwe.cwe89'])
        ->and(array_column($messages, 'line'))->toBe($expectedReportLines);
    foreach ($messages as $index => $message) {
        expect($message['message'])->toBe(in_array($index, $unknownSourceMessageIndices, true)
            ? $expectedUnknownMessage
            : $expectedRequestMessage)
            ->and($message['identifier'])->toBe('phpstanCwe.cwe89')
            ->and($message['ignorable'])->toBeTrue()
            ->and($message['tip'])->toStartWith('If you use wrap() for an SQL identifier, verify that PHPStan knows the argument is a string and the receiver is Illuminate\Database\Grammar or a subclass. Add or correct parameter types where needed. A string type alone does not make raw SQL safe. Use bound parameters for values.' . "\n")
            ->and($message['tip'])->toMatch('/\/\/ @phpstan-ignore phpstanCwe\.cwe89\.[a-f0-9]{64} \(<reason>\)$/');
    }
});

it('uses shared Laravel sources for raw SQL and direct database queries', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-89/laravel-input.php');
    $messages = array_values($result['files'])[0]['messages'];
    $laravelLines = [48, 49, 50, 51, 52, 53, 54, 55, 56, 58, 60, 82, 83];
    $databaseLines = [61, 62, 63, 64, 68, 69, 70, 85];
    $expectedLines = match ($config) {
        'config/cwe89-laravel.neon' => $laravelLines,
        'config/cwe89.neon' => $databaseLines,
        default => array_merge($laravelLines, $databaseLines),
    };
    sort($expectedLines);

    expect(array_column($messages, 'line'))->toBe($expectedLines)
        ->and(array_keys($result['files']))->toBe([dirname(__DIR__, 2) . '/tests/fixtures/CWE-89/laravel-input.php']);

    foreach ($messages as $message) {
        $probability = $message['line'] === 82 ? 45 : 80;
        expect($message['identifier'])->toBe('phpstanCwe.cwe89')
            ->and($message['ignorable'])->toBeTrue()
            ->and($message['message'])->toContain(
                'Severity: high.',
                'Probability: ' . $probability . '%.',
                'https://cwe.mitre.org/data/definitions/89.html',
            );
    }
})->with(['config/cwe89-laravel.neon', 'config/cwe89.neon', 'tests/fixtures/shared/extension.neon']);

it('filters reports below the minimum probability', function (): void {
    $result = analyseWithConfig('tests/fixtures/shared/filtered.neon');

    expect($result['totals']['file_errors'])->toBe(0);
});

it('reports Blade raw echoes at the view file and line', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-79/blade.neon');
    $templateFiles = [];

    foreach ($result['files'] as $path => $file) {
        if (str_ends_with($path, '.blade.php')) {
            $templateFiles[basename($path)] = $file['messages'];
        }
    }

    expect(array_keys($templateFiles))->toContain('home.blade.php', 'item.blade.php')
        ->and(array_column($templateFiles['home.blade.php'], 'line'))->toBe([3, 9, 12])
        ->and(array_column($templateFiles['item.blade.php'], 'line'))->toBe([1]);
    foreach ($templateFiles as $messages) {
        foreach ($messages as $message) {
            expect($message['identifier'])->toBe('phpstanCwe.cwe79')
                ->and($message['message'])->toContain(
                    'Severity: high.',
                    'Probability: 80%.',
                    'https://cwe.mitre.org/data/definitions/79.html'
                )
                ->and($message['ignorable'])->toBeTrue()
                ->and($message['tip'])->toMatch('/^Only if you are sure that this value is safe HTML, put \{\{-- @phpstan-ignore phpstanCwe\.cwe79\.[a-f0-9]{64} \(<reason>\) --\}\} immediately BEFORE this raw echo\. Give a reason with at least two words\.$/');
        }
    }
});

it('loads the Blade rule without the PHP rules', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-79/blade-only.neon');

    expect($result['totals']['file_errors'])->toBe(4)
        ->and(array_keys($result['files']))->not->toContain(dirname(__DIR__, 2).'/tests/fixtures/shared/integration.php');
});

it('filters Blade reports below the minimum probability', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-79/filtered-blade.neon');

    expect($result['totals']['file_errors'])->toBe(0);
});

it('reports Blade raw echoes and malformed package annotations', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-79/blade-ignores.neon');
    $messages = array_values($result['files'])[0]['messages'];

    $linesByIdentifier = [];
    foreach ($messages as $message) {
        $linesByIdentifier[$message['identifier']][] = $message['line'];
    }

    expect($linesByIdentifier['phpstanCwe.cwe79'])->toEqualCanonicalizing([2, 3, 4, 5, 8, 11, 14, 18, 20, 23, 24, 24, 26])
        ->and($linesByIdentifier['phpstanCwe.annotationFingerprint'])->toEqualCanonicalizing([1, 4, 6, 9, 12, 21, 24])
        ->and($linesByIdentifier['phpstanCwe.ignoreReason'])->toEqualCanonicalizing([4, 6, 9, 12, 21, 24]);
});
