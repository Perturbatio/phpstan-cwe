<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Ignore\CweIgnoreParser;
use PhpParser\Node\Stmt\Nop;
use PhpParser\Node\Stmt\Trait_;
use PHPStan\Parser\Parser;

covers(CweIgnoreParser::class);

it('throws when CWE rule files cannot be discovered', function (array|false $ruleFiles): void {
    $parser = $this->createStub(Parser::class);

    expect(fn (): CweIgnoreParser => new CweIgnoreParser($parser, $ruleFiles))
        ->toThrow(\RuntimeException::class, 'Cannot find CWE rule files for ignore annotations.');
})->with([
    'glob failure' => [false],
    'empty discovery' => [[]],
]);

it('throws when discovered files do not contain CWE numbers', function (): void {
    $parser = $this->createStub(Parser::class);

    expect(fn (): CweIgnoreParser => new CweIgnoreParser(
        $parser,
        ['/tmp/Rules/Other/OtherRule.php'],
    ))->toThrow(\RuntimeException::class, 'Cannot find CWE numbers for ignore annotations.');
});

it('creates a unique annotation pattern from discovered rule files', function (): void {
    $parser = $this->createStub(Parser::class);
    $filter = new CweIgnoreParser($parser, [
        '/tmp/Rules/Cwe22/Cwe22Rule.php',
        '/tmp/Rules/Cwe22/Cwe22LaravelRule.php',
        '/tmp/Rules/Cwe79/Cwe79Rule.php',
    ]);

    $property = new ReflectionProperty(CweIgnoreParser::class, 'annotationPattern');

    expect($property->getValue($filter))->toBe(
        '/\AphpstanCwe\.cwe(?:22|79)\.[a-z0-9.]+\z/i',
    );
});

it('discovers rule variants and preserves identifiers outside the package pattern', function (): void {
    $remaining = [
        'phpstanCwe.cwe306',
        'phpstanCwe.cwe999999.abc',
        'phpstanCweXcwe22.abc',
        'phpstanCwe.cwe22.',
        'argument.type',
    ];
    $statement = new Nop(['linesToIgnore' => [
        1 => [
            'phpstanCwe.cwe22.' . str_repeat('a', 64),
            'phpstanCwe.cwe79.abc',
            'phpstanCwe.cwe306.not.a.hash',
            'PHPSTANCWE.CWE98.ABC',
            ...$remaining,
        ],
    ]]);
    $parser = $this->createStub(Parser::class);
    $parser->method('parseString')->willReturn([$statement]);

    (new CweIgnoreParser($parser))->parseString('<?php ;');

    expect($statement->getAttribute('linesToIgnore'))->toBe([1 => $remaining]);
});

it('removes CWE-22 fingerprint annotations but preserves native identifiers', function (bool $structured): void {
    $fingerprintIdentifier = 'phpstanCwe.cwe22.' . str_repeat('a', 64);
    $identifiers = [$fingerprintIdentifier, 'phpstanCwe.cwe22', 'argument.type'];
    $annotations = $structured
        ? array_map(static fn (string $identifier): array => ['name' => $identifier, 'comment' => 'Reviewed input'], $identifiers)
        : $identifiers;
    $statement = new Nop(['linesToIgnore' => [33 => $annotations]]);
    $parser = $this->createStub(Parser::class);
    $parser->method('parseString')->willReturn([$statement]);

    (new CweIgnoreParser($parser))->parseString('<?php ;');

    expect($statement->getAttribute('linesToIgnore'))->toBe([33 => array_slice($annotations, 1)]);
})->with([false, true]);

it('skips a statement without native annotations and filters the next trait', function (): void {
    $statement = new Nop();
    $trait = new Trait_('View', [], ['linesToIgnore' => [6 => ['phpstanCwe.cwe79.abc']]]);
    $parser = $this->createStub(Parser::class);
    $parser->method('parseString')->willReturn([$statement, $trait]);

    expect((new CweIgnoreParser($parser))->parseString('<?php ; trait View {}'))->toBe([$statement, $trait])
        ->and($statement->hasAttribute('linesToIgnore'))->toBeFalse()
        ->and($trait->getAttribute('linesToIgnore'))->toBe([]);
});

it('removes package annotation identifiers without changing native annotations', function (): void {
    $packageIgnore = ['name' => 'phpstanCwe.cwe79.abc', 'comment' => 'Reviewed output'];
    $nativeIgnore = ['name' => 'phpstanCwe.cwe79', 'comment' => 'Native ignore'];
    $first = new Nop(['linesToIgnore' => [
        1 => null,
        2 => [$packageIgnore, $nativeIgnore],
        3 => ['phpstanCwe.cwe95.abc'],
    ]]);
    $trait = new Trait_('View', [], ['linesToIgnore' => [6 => [$packageIgnore]]]);
    $parser = $this->createStub(Parser::class);
    $parser->method('parseFile')->willReturn([$first, $trait]);
    $parser->method('parseString')->willReturn([]);
    $filter = new CweIgnoreParser($parser);

    expect($filter->parseFile('view.php'))->toBe([$first, $trait])
        ->and($first->getAttribute('linesToIgnore'))->toBe([1 => null, 2 => [$nativeIgnore]])
        ->and($trait->getAttribute('linesToIgnore'))->toBe([])
        ->and($filter->parseString(''))->toBe([]);
});
