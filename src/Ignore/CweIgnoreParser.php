<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Ignore;

use PhpParser\Node\Stmt;
use PhpParser\Node\Stmt\Trait_;
use PhpParser\NodeFinder;
use PHPStan\Parser\Parser;

final class CweIgnoreParser implements Parser
{
    private readonly string $annotationPattern;

    /**
     * @param array<int, string>|false|null $ruleFiles
     */
    public function __construct(private readonly Parser $parser, array|false|null $ruleFiles = null)
    {
        if ($ruleFiles === null) {
            $ruleFiles = glob(__DIR__ . '/../Rules/Cwe*/Cwe*Rule.php');
        }
        if ($ruleFiles === false || $ruleFiles === []) {
            throw new \RuntimeException('Cannot find CWE rule files for ignore annotations.');
        }

        $cweNumbers = [];
        foreach ($ruleFiles as $ruleFile) {
            if (preg_match('/\ACwe(\d+)\z/', basename(dirname($ruleFile)), $matches) === 1) {
                $cweNumbers[] = $matches[1];
            }
        }
        if ($cweNumbers === []) {
            throw new \RuntimeException('Cannot find CWE numbers for ignore annotations.');
        }

        $this->annotationPattern = '/\AphpstanCwe\.cwe(?:'
            . implode('|', array_unique($cweNumbers))
            . ')\.[a-z0-9.]+\z/i';
    }

    public function parseFile(string $file): array
    {
        return $this->filterNativeAnnotations($this->parser->parseFile($file));
    }

    public function parseString(string $sourceCode): array
    {
        return $this->filterNativeAnnotations($this->parser->parseString($sourceCode));
    }

    /**
     * @param Stmt[] $nodes
     * @return Stmt[]
     */
    private function filterNativeAnnotations(array $nodes): array
    {
        if ($nodes === []) {
            return $nodes;
        }

        // PHPStan also stores a copy of the native ignore annotations on each trait.
        foreach ([$nodes[0], ...(new NodeFinder())->findInstanceOf($nodes, Trait_::class)] as $node) {
            /** @var array<int, list<string|array{name: string, comment: string|null}>|null> $lines */
            $lines = $node->getAttribute('linesToIgnore', []);
            if ($lines === []) {
                continue;
            }

            foreach ($lines as $line => $ignoreAnnotations) {
                if ($ignoreAnnotations === null) {
                    continue;
                }
                $remaining = array_values(array_filter(
                    $ignoreAnnotations,
                    fn (string|array $ignore): bool => preg_match(
                        $this->annotationPattern,
                        is_string($ignore) ? $ignore : $ignore['name'],
                    ) !== 1,
                ));
                if ($remaining === []) {
                    unset($lines[$line]);
                } else {
                    $lines[$line] = $remaining;
                }
            }
            $node->setAttribute('linesToIgnore', $lines);
        }

        return $nodes;
    }
}
