<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe352;

use Perturbatio\PhpstanCwe\Blade\AnalysedFileCollector;
use Perturbatio\PhpstanCwe\CweReport;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreSet;
use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Parser\Parser;
use PHPStan\Rules\Rule;

/** @implements Rule<CollectedDataNode> */
final class Cwe352LaravelRule implements Rule
{
    public function __construct(
        private readonly Parser $parser,
        private readonly LaravelCsrfScanner $scanner,
        private readonly int $minProbability = 0,
    ) {
        CweReport::isEnabled($minProbability, $minProbability);
    }

    public function getNodeType(): string
    {
        return CollectedDataNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        $files = [];
        foreach (array_keys($node->get(AnalysedFileCollector::class)) as $file) {
            $files[$file] = $this->parser->parseFile($file);
        }

        $ignoreSets = [];
        foreach (CweIgnoreCollector::fromNode($node, 352) as $file => $ignores) {
            $ignoreSets[$file] = new CweIgnoreSet(352, $file, $ignores);
        }

        $reports = [];
        foreach ($this->scanner->scan($files) as $file => $findings) {
            foreach ($findings as $finding) {
                $fingerprint = CweFingerprint::make(352, [$file, $finding['identity']]);
                if (($ignoreSets[$file] ?? null)?->suppressesLines($fingerprint, $finding['line'], $finding['line']) === true) {
                    continue;
                }
                if (!CweReport::isEnabled($this->minProbability, $finding['probability'])) {
                    continue;
                }
                $tip = CweIgnoreSet::tip(352, $fingerprint, 'this route');
                if ($finding['usesSanctum'] ?? false) {
                    $tip = 'Check the Sanctum authentication and stateful middleware configuration. If the route accepts session cookies, check that CSRF token validation applies and that the route is not excluded. If the route is bearer-token-only, check that cookies cannot authenticate requests.'
                        . "\n" . $tip;
                }
                $reports[] = CweReport::make(
                    352,
                    sprintf('Laravel route %s has no recognised CSRF protection.', $finding['identity']),
                    'high',
                    $finding['probability'],
                    $file,
                    $finding['line'],
                    $tip,
                    $fingerprint,
                );
            }
        }
        foreach ($ignoreSets as $ignoreSet) {
            array_push($reports, ...$ignoreSet->reports());
        }

        return $reports;
    }
}
