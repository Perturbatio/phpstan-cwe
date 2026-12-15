<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Rules\Cwe94\Cwe94Collector;
use Perturbatio\PhpstanCwe\Rules\Cwe94\Cwe94Rule;
use PHPStan\Collectors\Collector;
use PHPStan\Reflection\ReflectionProvider;
use PHPStan\Rules\Rule;
use PHPStan\Testing\RuleTestCase;

class Cwe94BladeRuleTestCase extends RuleTestCase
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
            new Cwe94Collector(self::getContainer()->getByType(ReflectionProvider::class), true),
            new CweIgnoreCollector(),
        ];
    }
}

uses(Cwe94BladeRuleTestCase::class);

covers(Cwe94Collector::class, Cwe94Rule::class);

it('characterises audit cases for Laravel input, Blade flow, and Storage paths', function (): void {
    $dynamic = 'CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html';
    $request = 'CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html';
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/audit-blade.php'], [
        [$request, 9], [$request, 10], [$dynamic, 12], [$dynamic, 15], [$dynamic, 16], [$dynamic, 17], [$dynamic, 19], [$dynamic, 21], [$dynamic, 23], [$dynamic, 24],
    ]);
});

it('compiles Blade echo syntax even when the text resembles another template language', function (): void {
    $compiler = new Illuminate\View\Compilers\BladeCompiler(new Illuminate\Filesystem\Filesystem(), sys_get_temp_dir());

    expect($compiler->compileString('Hello {{ $name }}'))->toContain('<?php echo')
        ->and($compiler->compileString('{{-- {{ $name }} --}}'))->not->toContain('<?php echo')
        ->and($compiler->compileString('{{-- note --}} {{ $name }}'))->toContain('<?php echo');
});

it('reports persisted Blade output with identifiable dynamic template code', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/blade-compilation.php'], [
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 12],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 13],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 14],
    ]);
});

it('follows Blade template copies and rejects unsupported cases', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/blade-edge-cases.php'], [
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 11],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 12],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 13],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 27],
    ]);
});

it('matches a later Storage disk path without equating native paths', function (): void {
    $this->analyse([__DIR__ . '/../fixtures/CWE-94/storage-load.php'], [
        ['CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html', 7],
        ['CWE-94: Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources. Severity: medium. Probability: 75%. https://cwe.mitre.org/data/definitions/94.html', 9],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 11],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 12],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 14],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 16],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 18],
        ['CWE-94: Request input is written into PHP code. Do not generate PHP code from request input. Severity: high. Probability: 90%. https://cwe.mitre.org/data/definitions/94.html', 21],
        ['CWE-94: Fixed PHP code is written to a PHP file. Review the generated code. Severity: low. Probability: 20%. https://cwe.mitre.org/data/definitions/94.html', 23],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 25],
        ['CWE-94: Dynamic PHP code is written to a PHP file. Review the generated code and its sources. Severity: medium. Probability: 50%. https://cwe.mitre.org/data/definitions/94.html', 29],
    ]);
});
