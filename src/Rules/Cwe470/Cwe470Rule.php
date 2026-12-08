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
 * @phpstan-import-type Cwe470CollectedEvent from Cwe470Collector
 * @phpstan-import-type Cwe470FlowEvent from Cwe470Collector
 * @phpstan-type Cwe470Facts array{ordinary: list<string>, method: list<string>}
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
        /** @var array<string, list<Cwe470CollectedEvent|null>> $eventsByFile */
        $eventsByFile = $node->get(Cwe470Collector::class);
        /** @var array<string, list<list<int>>> $fixedMapsByFile */
        $fixedMapsByFile = $node->get(FixedClassMapCollector::class);

        return CweFileReports::forFiles(
            470,
            $this->minProbability,
            'the selected target',
            array_keys($eventsByFile),
            CweIgnoreCollector::fromNode($node, 470),
            fn (string $file, CweFileReports $reports) => $this->reportsForFile($file, $eventsByFile[$file] ?? [], $fixedMapsByFile[$file][0] ?? [], $reports),
        );
    }

    /** @param list<Cwe470CollectedEvent|null> $events
     * @param list<int> $fixedMapOffsets
     */
    private function reportsForFile(string $file, array $events, array $fixedMapOffsets, CweFileReports $reports): void
    {
        $functionScopes = [];
        foreach ($events as $event) {
            if ($event !== null && $event['kind'] === 'function') {
                $functionScopes[strtolower($event['scope'])] = true;
            }
        }
        $expandedEvents = [];
        foreach ($events as $event) {
            if ($event !== null && $event['kind'] === 'sinks') {
                if (!isset($event['shadow']) || !($functionScopes[strtolower($event['shadow'])] ?? false)) {
                    array_push($expandedEvents, ...$event['sinks']);
                    array_push($expandedEvents, ...($event['callbackCalls'] ?? []));
                }
                array_push($expandedEvents, ...($event['calls'] ?? []));
            } else {
                $expandedEvents[] = $event;
            }
        }
        $flowEvents = [];
        foreach ($expandedEvents as $event) {
            if ($event === null) {
                continue;
            }
            if ($event['kind'] === 'assignment' || $event['kind'] === 'sink') {
                if (isset($event['fixedMapOffset']) && in_array($event['fixedMapOffset'], $fixedMapOffsets, true)) {
                    $event['request'] = false;
                    $event['variables'] = isset($event['fixedMapPrevious']) ? [$event['fixedMapPrevious']] : [];
                }
                if (isset($event['methodMapOffset']) && in_array($event['methodMapOffset'], $fixedMapOffsets, true)) {
                    $event['methodMapSafe'] = true;
                }
            }
            if ($event['kind'] === 'namedCall'
                && isset($event['targetSink']['fixedMapOffset'])
                && in_array($event['targetSink']['fixedMapOffset'], $fixedMapOffsets, true)
            ) {
                $event['targetSink']['request'] = false;
                $event['targetSink']['variables'] = [];
            }
            if ($event['kind'] === 'call') {
                foreach ($event['arguments'] as $index => $argument) {
                    if (isset($argument['fixedMapOffset']) && in_array($argument['fixedMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['request'] = false;
                        $event['arguments'][$index]['variables'] = [];
                    }
                    if (isset($argument['methodMapOffset']) && in_array($argument['methodMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['methodMapSafe'] = true;
                    }
                }
            } elseif (($event['kind'] === 'namedCall' || $event['kind'] === 'variableCall') && $event['arguments'] !== null) {
                foreach ($event['arguments'] as $index => $argument) {
                    if (isset($argument['fixedMapOffset']) && in_array($argument['fixedMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['request'] = false;
                        $event['arguments'][$index]['variables'] = [];
                    }
                    if (isset($argument['methodMapOffset']) && in_array($argument['methodMapOffset'], $fixedMapOffsets, true)) {
                        $event['arguments'][$index]['methodMapSafe'] = true;
                    }
                }
            }

            $flowEvents[] = $event;
        }
        $findings = [];
        foreach (LocalAssignmentFlow::sinks(Cwe470FunctionFlow::expand($flowEvents), $this->resolveFacts(...)) as [$event, $facts]) {
            $facts = in_array($event['pattern'] ?? null, ['function', 'object-method', 'static-method', 'callback', 'callback-method', 'callback-uncertain'], true) ? $facts['method'] : $facts['ordinary'];
            if ($facts === []) {
                continue;
            }
            $offset = $event['reportOffset'] ?? $event['offset'];
            $event['scope'] = $event['reportScope'] ?? $event['scope'];
            $key = $event['pattern'] ?? 'class';
            if (!isset($findings[$offset][$key])) {
                $findings[$offset][$key] = [$event, []];
            }
            $findings[$offset][$key][1] = array_unique([...$findings[$offset][$key][1], ...$facts]);
        }
        ksort($findings);
        foreach ($findings as $offset => $patterns) {
            foreach ($patterns as [$event, $facts]) {
                sort($facts);
                $pattern = $event['pattern'] ?? null;
                $fingerprint = CweFingerprint::make(470, [$file, $event['scope'], ...($pattern !== null ? [$pattern] : []), ... (isset($event['targetIdentity']) ? [$event['targetIdentity']] : []), $event['expression'], ...$facts]);
                $reports->add(
                    $fingerprint,
                    $offset,
                    $event['line'],
                    match ($pattern) {
                        'function' => 'Request input selects a function to call. Select a function from a fixed allow-list.',
                        'reflection-class' => 'Request input selects a class through reflection. Select a class from a fixed allow-list.',
                        'reflection-function' => 'Request input selects a function through reflection. Select a function from a fixed allow-list.',
                        'reflection-method' => 'Request input selects a method through reflection. Select a method from a fixed allow-list.',
                        'reflection-lookup' => 'Request input selects a class for reflection. This lookup may trigger autoloading. Select a class from a fixed allow-list.',
                        'autoload' => 'Request input selects a class for lookup. This lookup may trigger autoloading. Select a class from a fixed allow-list.',
                        'object-method' => 'Request input selects an object method to call. Select a method from a fixed allow-list.',
                        'static-method' => 'Request input selects a static method to call. Select a method from a fixed allow-list.',
                        'static-class' => 'Request input selects a class for a static method call. Select a class from a fixed allow-list.',
                        'callback' => 'Request input selects a callback to call. Select a callback from a fixed allow-list.',
                        'callback-class' => 'Request input selects a class for a callback. Select a class from a fixed allow-list.',
                        'callback-method' => 'Request input selects a callback method to call. Select a method from a fixed allow-list.',
                        'callback-uncertain' => 'Request input may select a callback from an unpacked array. Check the callback against a fixed allow-list.',
                        default => 'Request input selects a class to instantiate. Select a class from a fixed allow-list.',
                    },
                    'high',
                    $pattern === 'callback-uncertain' ? 50 : self::PROBABILITY,
                );
            }
        }
    }

    /**
     * @param Cwe470FlowEvent $event
     * @param array<string, Cwe470Facts> $variables
     * @return Cwe470Facts
     */
    private function resolveFacts(array $event, array $variables, bool $isAssignment): array
    {
        $facts = [
            'ordinary' => $event['request'] ? [$event['expression']] : [],
            'method' => $event['request'] ? [$event['expression']] : [],
        ];
        foreach ($event['variables'] as $name) {
            foreach (['ordinary', 'method'] as $kind) {
                array_push($facts[$kind], ...($variables[$name][$kind] ?? []));
            }
        }
        if ($event['methodMapSafe'] ?? false) {
            $facts['method'] = isset($event['methodMapPrevious'])
                ? ($variables[$event['methodMapPrevious']]['method'] ?? [])
                : [];
        }
        foreach (['ordinary', 'method'] as $kind) {
            if ($isAssignment && $facts[$kind] !== []) {
                $facts[$kind][] = $event['expression'];
            }
            $facts[$kind] = array_unique($facts[$kind]);
            sort($facts[$kind]);
        }

        return $facts;
    }
}
