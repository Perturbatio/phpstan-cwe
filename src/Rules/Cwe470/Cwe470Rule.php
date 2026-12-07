<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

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
 * @phpstan-import-type Cwe470Event from Cwe470Collector
 * @phpstan-import-type Cwe470FlowEvent from Cwe470Collector
 * @phpstan-type Cwe470Facts list<string>
 * @implements Rule<CollectedDataNode>
 */
final class Cwe470Rule implements Rule
{
    // The declaration cannot be covered; the report test checks the score.
    // @pest-mutate-ignore
    private const int PROBABILITY = 80;

    public function __construct(private readonly int $minProbability = 0)
    {
        CweReport::isEnabled($minProbability, self::PROBABILITY);
    }

    public function getNodeType(): string
    {
        return CollectedDataNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        /** @var array<string, list<Cwe470Event|null>> $eventsByFile */
        $eventsByFile = $node->get(Cwe470Collector::class);
        /** @var array<string, list<list<int>>> $fixedMapsByFile */
        $fixedMapsByFile = $node->get(FixedClassMapCollector::class);

        return CweFileReports::forFiles(
            470,
            $this->minProbability,
            'the selected class',
            array_keys($eventsByFile),
            CweIgnoreCollector::fromNode($node, 470),
            fn (string $file, CweFileReports $reports) => $this->reportsForFile($file, $eventsByFile[$file] ?? [], $fixedMapsByFile[$file][0] ?? [], $reports),
        );
    }

    /** @param list<Cwe470Event|null> $events
     * @param list<int> $fixedMapOffsets
     */
    private function reportsForFile(string $file, array $events, array $fixedMapOffsets, CweFileReports $reports): void
    {
        $flowEvents = [];
        foreach ($events as $event) {
            if ($event === null) {
                continue;
            }
            if ($event['kind'] === 'assignment' || $event['kind'] === 'sink') {
                if (isset($event['fixedMapOffset']) && in_array($event['fixedMapOffset'], $fixedMapOffsets, true)) {
                    $event['request'] = false;
                    $event['variables'] = [];
                }
            }
            if ($event['kind'] === 'call') {
                foreach ($event['arguments'] as $index => $argument) {
                    if (isset($argument['fixedMapOffset']) && in_array($argument['fixedMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['request'] = false;
                        $event['arguments'][$index]['variables'] = [];
                    }
                }
            } elseif (($event['kind'] === 'namedCall' || $event['kind'] === 'variableCall') && $event['arguments'] !== null) {
                foreach ($event['arguments'] as $index => $argument) {
                    if (isset($argument['fixedMapOffset']) && in_array($argument['fixedMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['request'] = false;
                        $event['arguments'][$index]['variables'] = [];
                    }
                }
            }

            $flowEvents[] = $event;
        }
        $findings = [];
        foreach (LocalAssignmentFlow::sinks(Cwe470FunctionFlow::expand($flowEvents), $this->resolveFacts(...)) as [$event, $facts]) {
            if ($facts === []) {
                continue;
            }
            $offset = $event['reportOffset'] ?? $event['offset'];
            $event['scope'] = $event['reportScope'] ?? $event['scope'];
            if (!isset($findings[$offset])) {
                $findings[$offset] = [$event, []];
            }
            $findings[$offset][1] = array_unique([...$findings[$offset][1], ...$facts]);
        }
        ksort($findings);
        foreach ($findings as $offset => [$event, $facts]) {
            sort($facts);
            $fingerprint = CweFingerprint::make(470, [$file, $event['scope'], $event['expression'], ...$facts]);
            $reports->add(
                $fingerprint,
                $offset,
                $event['line'],
                'Request input selects a class to instantiate. Select a class from a fixed allow-list.',
                'high',
                self::PROBABILITY,
            );
        }
    }

    /**
     * @param Cwe470FlowEvent $event
     * @param array<string, Cwe470Facts> $variables
     * @return Cwe470Facts
     */
    private function resolveFacts(array $event, array $variables, bool $isAssignment): array
    {
        $facts = $event['request'] ? [$event['expression']] : [];
        foreach ($event['variables'] as $name) {
            $facts = [...$facts, ...($variables[$name] ?? [])];
        }
        if ($isAssignment && $facts !== []) {
            $facts[] = $event['expression'];
        }

        $facts = array_unique($facts);
        sort($facts);

        return $facts;
    }
}
