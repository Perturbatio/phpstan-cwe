<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe94;

use Perturbatio\PhpstanCwe\ClosureScopeIsolation;
use Perturbatio\PhpstanCwe\CweFileReports;
use Perturbatio\PhpstanCwe\CweReport;
use Perturbatio\PhpstanCwe\Ignore\CweFingerprint;
use Perturbatio\PhpstanCwe\Ignore\CweIgnoreCollector;
use Perturbatio\PhpstanCwe\LocalAssignmentFlow;
use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Node\CollectedDataNode;
use PHPStan\Rules\Rule;

/**
 * @phpstan-import-type Cwe94Sink from Cwe94Collector
 * @phpstan-import-type Cwe94Scope from Cwe94Collector
 * @phpstan-import-type Cwe94Assignment from Cwe94Collector
 * @phpstan-type ResolvedFacts array{request: bool, decoded: bool, php: bool, blade: bool, constant: bool, assignments: list<string>}
 * @implements Rule<CollectedDataNode>
 */
final class Cwe94Rule implements Rule
{
    public function __construct(private readonly int $minProbability = 0)
    {
        CweReport::isEnabled($minProbability, $minProbability);
    }

    public function getNodeType(): string
    {
        return CollectedDataNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        /** @var array<string, list<Cwe94Assignment|Cwe94Sink|Cwe94Scope|null>> $eventsByFile */
        $eventsByFile = $node->get(Cwe94Collector::class);
        return CweFileReports::forFiles(
            94,
            $this->minProbability,
            'the generated PHP code',
            array_keys($eventsByFile),
            CweIgnoreCollector::fromNode($node, 94),
            function (string $file, CweFileReports $reports) use ($eventsByFile): void {
                $events = [];
                foreach (ClosureScopeIsolation::isolate($eventsByFile[$file] ?? []) as [$event, $scope]) {
                    $event['scope'] = $scope;
                    $events[] = $event;
                }
                $streamPaths = $this->resolveStreamPaths($events);
                foreach (LocalAssignmentFlow::sinks($events, $this->resolveFacts(...)) as [$event, $facts]) {
                    $includedPath = $facts['request'] ? $this->matchingLoadPath($event, $events, $streamPaths) : null;
                    $existingFinding = $facts['php'] && !($event['includedInputOnly'] ?? false);
                    if (!$existingFinding && $includedPath === null) {
                        continue;
                    }
                    $loaded = $this->hasLaterLoad($event, $events);
                    [$severity, $probability, $reason] = match (true) {
                        !$existingFinding => ['high', 90, 'Request input is written to a file used in an include or require. Do not include files that contain request input.'],
                        $facts['request'] => ['high', 90, 'Request input is written into PHP code. Do not generate PHP code from request input.'],
                        $facts['decoded'] => ['high', 90, 'Decoded data is written into PHP code. Do not generate PHP code from decoded data.'],
                        $facts['constant'] => ['low', 20, 'Fixed PHP code is written to a PHP file. Review the generated code.'],
                        $loaded => ['medium', 75, 'Dynamic PHP code is written to a PHP file that is loaded later. Review the generated code and its sources.'],
                        default => ['medium', 50, 'Dynamic PHP code is written to a PHP file. Review the generated code and its sources.'],
                    };
                    $assignments = $facts['assignments'];
                    sort($assignments);
                    $fingerprint = CweFingerprint::make(94, [
                        $file,
                        $event['scope'],
                        $event['expression'],
                        sprintf('%d%d', $facts['request'], $facts['constant']),
                        ...$assignments,
                        ...($facts['decoded'] && !$facts['request'] ? ['decoded'] : []),
                        ...($loaded && !$facts['request'] && !$facts['decoded'] && !$facts['constant'] ? ['later-load'] : []),
                        ...($includedPath === null || $existingFinding ? [] : ['included-input', $includedPath]),
                    ]);
                    $reports->add($fingerprint, $event['offset'], $event['line'], $reason, $severity, $probability);
                }
            },
        );
    }

    /**
     * @param list<Cwe94Assignment|Cwe94Sink> $events
     * @return array<string, array<int, string>>
     */
    private function resolveStreamPaths(array $events): array
    {
        usort($events, self::compareEventOffsets(...));
        $paths = [];
        $resolved = [];
        foreach ($events as $event) {
            $scope = $event['scope'];
            $paths[$scope] ??= [];
            if ($event['kind'] === 'assignment') {
                unset($paths[$scope][$event['variable']]);
                if (isset($event['streamPath'])) {
                    $paths[$scope][$event['variable']] = $event['streamPath'];
                }
                continue;
            }
            if (isset($event['streamClose'])) {
                unset($paths[$scope][$event['streamClose']]);
                continue;
            }
            if (isset($event['stream'])) {
                $path = $paths[$scope][$event['stream']] ?? null;
                if ($path === null) {
                    continue;
                }
                $resolved[$scope][$event['offset']] = $path;
            }
        }

        return $resolved;
    }

    /**
     * @param Cwe94Assignment|Cwe94Sink $left
     * @param Cwe94Assignment|Cwe94Sink $right
     */
    private static function compareEventOffsets(array $left, array $right): int
    {
        return $left['offset'] <=> $right['offset'];
    }

    /**
     * @param array{scope: string, offset: int, path?: string, disk?: string, load?: bool} $sink
     * @param list<Cwe94Assignment|Cwe94Sink> $events
     * @param array<string, array<int, string>> $streamPaths
     */
    private function matchingLoadPath(array $sink, array $events, array $streamPaths): ?string
    {
        $path = $sink['path'] ?? $streamPaths[$sink['scope']][$sink['offset']] ?? null;
        if ($path === null || isset($sink['disk'])) {
            return null;
        }
        foreach ($events as $event) {
            if ($event['kind'] === 'sink'
                && ($event['load'] ?? false)
                && !isset($event['disk'])
                && ($event['path'] ?? null) === $path
                && $event['scope'] === $sink['scope']
            ) {
                return $path;
            }
        }

        return null;
    }

    /**
     * @param array{scope: string, offset: int, endOffset?: int, path?: string, disk?: string} $sink
     * @param list<Cwe94Assignment|Cwe94Sink> $events
     */
    private function hasLaterLoad(array $sink, array $events): bool
    {
        if (!isset($sink['path'])) {
            return false;
        }
        $next = null;
        foreach ($events as $event) {
            if ($event['kind'] !== 'sink'
                || !isset($event['path'])
                || $event['scope'] !== $sink['scope']
                || $event['path'] !== $sink['path']
                || ($event['disk'] ?? null) !== ($sink['disk'] ?? null)
                || $event['offset'] <= ($sink['endOffset'] ?? $sink['offset'])
                || ($next !== null && $event['offset'] >= $next['offset'])
            ) {
                continue;
            }
            $next = $event;
        }

        return ($next['load'] ?? false) === true;
    }

    /**
     * @param Cwe94Assignment|Cwe94Sink $event
     * @param array<string, ResolvedFacts> $variables
     * @return ResolvedFacts
     */
    private function resolveFacts(array $event, array $variables, bool $isAssignment): array
    {
        $request = $event['request'];
        $decoded = $event['decoded'] ?? false;
        $php = $event['php'];
        $blade = $event['blade'];
        $constant = $event['constant'];
        $assignments = [];
        foreach ($event['variables'] as $variable) {
            $previous = $variables[$variable] ?? null;
            if ($previous === null) {
                continue;
            }
            $request = $request || $previous['request'];
            $decoded = $decoded || $previous['decoded'];
            if (in_array($variable, $event['codeVariables'], true)) {
                $php = $php || $previous['php'];
                $blade = $blade || $previous['blade'];
            }
            if (in_array($variable, $event['compiledVariables'], true)) {
                $php = $php || $previous['blade'] || $previous['php'];
            }
            $assignments = [...$assignments, ...$previous['assignments']];
        }
        if ($isAssignment) {
            $assignments[] = $event['expression'];
        }

        return ['request' => $request, 'decoded' => $decoded, 'php' => $php, 'blade' => $blade, 'constant' => $constant, 'assignments' => array_values(array_unique($assignments))];
    }
}
