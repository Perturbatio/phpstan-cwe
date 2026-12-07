<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\ClosureScopeIsolation;

/**
 * @phpstan-import-type Cwe470Event from Cwe470Collector
 * @phpstan-import-type Cwe470FlowEvent from Cwe470Collector
 */
final class Cwe470ClosureFlow
{
    /**
     * @param list<Cwe470Event|null> $events
     * @return list<Cwe470FlowEvent>
     */
    public static function isolate(array $events): array
    {
        $probes = [];
        foreach ($events as $event) {
            if ($event === null || $event['kind'] !== 'scope') {
                continue;
            }
            foreach ([$event['offset'], $event['offset'] + 1] as $position) {
                $probes[] = [
                    'kind' => 'sink',
                    'scope' => $event['scope'],
                    'offset' => $position,
                    'line' => 0,
                ];
            }
        }

        $scopes = [];
        $scopeEvents = [];
        foreach ($events as $event) {
            if ($event === null || !in_array($event['kind'], ['call', 'function', 'namedCall', 'variableCall'], true)) {
                $scopeEvents[] = $event;
            }
        }
        foreach (ClosureScopeIsolation::isolate([...$scopeEvents, ...$probes]) as [$event, $scope]) {
            if ($event['kind'] === 'sink' && $event['line'] === 0) {
                $scopes[$event['scope']][$event['offset']] = $scope;
            }
        }

        $flowEvents = [];
        foreach (ClosureScopeIsolation::isolate($scopeEvents) as [$event, $scope]) {
            $event['scope'] = $scope;
            $flowEvents[] = $event;
        }
        foreach ($events as $event) {
            if ($event === null || $event['kind'] !== 'scope') {
                continue;
            }
            foreach ($event['captures'] as $name) {
                $flowEvents[] = [
                    'kind' => 'assignment',
                    'scope' => $scopes[$event['scope']][$event['offset'] + 1],
                    'sourceScope' => $scopes[$event['scope']][$event['offset']],
                    'offset' => $event['offset'],
                    'startOffset' => $event['offset'],
                    'variable' => $name,
                    'expression' => '$' . $name,
                    'request' => false,
                    'variables' => [$name],
                ];
            }
        }
        foreach ($events as $event) {
            if ($event === null || $event['kind'] !== 'call') {
                continue;
            }
            foreach ($event['arguments'] as $argument) {
                $flowEvents[] = [
                    'kind' => 'assignment',
                    'scope' => $scopes[$event['scope']][$event['offset'] + 1],
                    'sourceScope' => $scopes[$event['scope']][$event['offset']],
                    'offset' => $event['offset'],
                    'startOffset' => $event['offset'],
                    ...$argument,
                ];
            }
        }

        return $flowEvents;
    }
}
