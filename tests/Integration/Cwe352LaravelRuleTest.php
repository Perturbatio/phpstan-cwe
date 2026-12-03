<?php

declare(strict_types=1);

it('loads the Laravel CSRF rule and reports unprotected and uncertain routes', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-352/laravel.neon', 'tests/fixtures/CWE-352/laravel.php');
    $file = dirname(__DIR__) . '/fixtures/CWE-352/laravel.php';
    $messages = $result['files'][$file]['messages'];

    expect($result['totals']['file_errors'])->toBe(4)
        ->and(array_column($messages, 'line'))->toBe([5, 6, 8, 12])
        ->and(array_column($messages, 'identifier'))->toBe(array_fill(0, 4, 'phpstanCwe.cwe352'))
        ->and(array_column($messages, 'message'))->toBe([
            'CWE-352: Laravel route post(\'/open\') has no recognised CSRF protection. Severity: high. Probability: 85%. https://cwe.mitre.org/data/definitions/352.html',
            'CWE-352: Laravel route post(\'/auth\') has no recognised CSRF protection. Severity: high. Probability: 55%. https://cwe.mitre.org/data/definitions/352.html',
            'CWE-352: Laravel route get(\'/read\') has no recognised CSRF protection. Severity: high. Probability: 45%. https://cwe.mitre.org/data/definitions/352.html',
            'CWE-352: Laravel route post(\'/excluded\') has no recognised CSRF protection. Severity: high. Probability: 85%. https://cwe.mitre.org/data/definitions/352.html',
        ]);
});

it('loads the Laravel CSRF rule from the full extension', function (): void {
    $result = analyseWithConfig('tests/fixtures/CWE-352/extension.neon', 'tests/fixtures/CWE-352/laravel.php');
    $messages = $result['files'][dirname(__DIR__) . '/fixtures/CWE-352/laravel.php']['messages'];

    expect(array_column($messages, 'identifier'))->toBe([
        'phpstanCwe.cwe352',
        'phpstanCwe.cwe352',
        'phpstanCwe.cwe352',
        'phpstanCwe.cwe352',
    ]);
});

it('shows Sanctum guidance in PHPStan reports', function (string $config): void {
    $result = analyseWithConfig($config, 'tests/fixtures/CWE-352/sanctum.php');
    $messages = $result['files'][dirname(__DIR__) . '/fixtures/CWE-352/sanctum.php']['messages'];

    expect($result['totals']['file_errors'])->toBe(2)
        ->and(array_column($messages, 'line'))->toBe([5, 6])
        ->and($messages[0]['identifier'])->toBe('phpstanCwe.cwe352')
        ->and($messages[0]['message'])->toContain('Probability: 55%')
        ->and($messages[0]['tip'])->toContain('Check the Sanctum authentication and stateful middleware configuration.', 'CSRF token validation', 'bearer-token-only', '@phpstan-ignore phpstanCwe.cwe352.')
        ->and($messages[1]['tip'])->not->toContain('Sanctum');
})->with([
    'individual configuration' => 'tests/fixtures/CWE-352/laravel.neon',
    'full extension' => 'tests/fixtures/CWE-352/extension.neon',
]);
