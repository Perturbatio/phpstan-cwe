<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use Perturbatio\PhpstanCwe\ClosureScopeIsolation;

/**
 * @phpstan-import-type Cwe470Event from Cwe470Collector
 * @phpstan-import-type Cwe470FlowEvent from Cwe470Collector
 * @phpstan-import-type Cwe470Function from Cwe470Collector
 * @phpstan-import-type Cwe470NamedCall from Cwe470Collector
 * @phpstan-import-type Cwe470VariableCall from Cwe470Collector
 * @phpstan-type Cwe470ClosureDefinition array{scope: string, parent: string, offset: int, parameters: list<array{name: string, supported: bool}>, captures: list<string>, references: list<string>}
 * @phpstan-type Cwe470ScheduledFlow Cwe470FlowEvent|Cwe470NamedCall|Cwe470VariableCall
 */
final class Cwe470FunctionFlow
{
    /**
     * @param list<Cwe470Event|null> $events
     * @return list<Cwe470FlowEvent>
     */
    public static function expand(array $events): array
    {
        $functions = [];
        $calls = [];
        $scopeEvents = [];
        foreach ($events as $event) {
            if ($event === null) {
                continue;
            }
            if ($event['kind'] === 'function') {
                $functions[strtolower($event['scope'])] = $event;
            } elseif ($event['kind'] === 'namedCall' || $event['kind'] === 'variableCall') {
                $calls[] = $event;
            } elseif ($event['kind'] === 'scope') {
                $scopeEvents[] = $event;
            }
        }

        $probes = [];
        foreach ($calls as $call) {
            $probes[] = [
                'kind' => 'sink', 'scope' => $call['scope'], 'offset' => $call['offset'],
            ];
        }
        foreach ($scopeEvents as $closure) {
            $probes[] = ['kind' => 'sink', 'scope' => $closure['scope'], 'offset' => $closure['offset']];
            $probes[] = ['kind' => 'sink', 'scope' => $closure['scope'], 'offset' => $closure['offset'] + 1];
        }
        $scheduled = Cwe470ClosureFlow::isolate($events);
        $callScopes = ClosureScopeIsolation::isolate([...$scopeEvents, ...$probes]);
        foreach ($calls as $index => $call) {
            $call['scope'] = $callScopes[$index][1];
            if (isset($call['targetSink'])) {
                $call['targetSink']['scope'] = $call['scope'];
                $scheduled[] = $call['targetSink'];
            }
            $scheduled[] = $call;
        }
        $closures = [];
        foreach ($scopeEvents as $index => $closure) {
            $parentScope = $callScopes[count($calls) + 2 * $index][1];
            $closureScope = $callScopes[count($calls) + 2 * $index + 1][1];
            $closures[$closure['offset']] = [
                'scope' => $closureScope,
                'parent' => $parentScope,
                'offset' => $closure['offset'],
                'parameters' => $closure['parameters'] ?? [],
                'captures' => $closure['captures'],
                'references' => $closure['references'] ?? [],
            ];
            foreach ($closure['captures'] as $name) {
                $scheduled[] = [
                    'kind' => 'assignment', 'scope' => $closureScope . '#capture',
                    'sourceScope' => $closureScope, 'offset' => $closure['offset'],
                    'startOffset' => $closure['offset'], 'variable' => $name,
                    'expression' => '$' . $name, 'request' => false, 'variables' => [$name],
                ];
            }
        }
        usort($scheduled, static fn (array $left, array $right): int => $left['offset'] <=> $right['offset']);

        $result = [];
        $sequence = 0;
        $invocation = 0;
        $callables = [];
        self::schedule($scheduled, $scheduled, $functions, $closures, $callables, '', [], $sequence, $invocation, $result);

        return $result;
    }

    /**
     * @param list<Cwe470ScheduledFlow> $events
     * @param list<Cwe470ScheduledFlow> $allEvents
     * @param array<string, Cwe470Function> $functions
     * @param array<int, Cwe470ClosureDefinition> $closures
     * @param array<string, array<string, array{offset: int, suffix: string}>> $callables
     * @param list<string> $stack
     * @param list<Cwe470FlowEvent> $result
     */
    private static function schedule(
        array $events,
        array $allEvents,
        array $functions,
        array $closures,
        array &$callables,
        string $suffix,
        array $stack,
        int &$sequence,
        int &$invocation,
        array &$result,
    ): void {
        foreach ($events as $event) {
            if ($event['kind'] !== 'namedCall' && $event['kind'] !== 'variableCall') {
                if ($event['kind'] === 'assignment' && !isset($event['sourceScope'])) {
                    $runtimeScope = $event['scope'] . $suffix;
                    $callable = isset($event['callableOffset'])
                        ? ['offset' => $event['callableOffset'], 'suffix' => $suffix]
                        : (isset($event['callableVariable']) ? ($callables[$runtimeScope][$event['callableVariable']] ?? null) : null);
                    unset($callables[$runtimeScope][$event['variable']]);
                    if ($callable !== null) {
                        $callables[$runtimeScope][$event['variable']] = $callable;
                    }
                }
                if ($event['kind'] === 'sink') {
                    $event['reportOffset'] = $event['offset'];
                    $event['reportScope'] = $event['scope'];
                }
                $event['scope'] .= $suffix;
                if (isset($event['sourceScope'])) {
                    $event['sourceScope'] .= $suffix;
                }
                $event['offset'] = $sequence++;
                $result[] = $event;
                continue;
            }
            $closure = null;
            if ($event['kind'] === 'variableCall') {
                $callable = $callables[$event['scope'] . $suffix][$event['variable']] ?? null;
                if ($callable === null || !isset($closures[$callable['offset']])) {
                    continue;
                }
                $closure = $closures[$callable['offset']];
                $closureSuffix = $callable['suffix'];
                $key = $closure['scope'];
                $function = ['scope' => $closure['scope'], 'parameters' => $closure['parameters']];
            } else {
                $key = strtolower($event['target']);
                if (!isset($functions[$key]) && $event['fallback'] !== null) {
                    $key = strtolower($event['fallback']);
                }
                if (!isset($functions[$key])) {
                    continue;
                }
                $function = $functions[$key];
                if (($event['requireFixed'] ?? false) && !($function['fixedDispatch'] ?? false)) {
                    continue;
                }
            }
            if (in_array($key, $stack, true) || count($stack) >= 8) {
                continue;
            }
            $bindings = self::bindings($event, $function);
            if ($bindings === null) {
                continue;
            }
            $newSuffix = '#call' . ++$invocation;
            if ($closure !== null) {
                foreach ([$closure['captures'], $closure['references']] as $captureType => $names) {
                    foreach ($names as $name) {
                        $result[] = [
                            'kind' => 'assignment',
                            'scope' => $closure['scope'] . $newSuffix,
                            'sourceScope' => ($captureType === 0 ? $closure['scope'] . '#capture' : $closure['parent']) . $closureSuffix,
                            'offset' => $sequence++, 'startOffset' => $event['offset'],
                            'variable' => $name, 'expression' => '$' . $name,
                            'request' => false, 'variables' => [$name],
                        ];
                    }
                }
            }
            foreach ($bindings as $binding) {
                $result[] = [
                    'kind' => 'assignment',
                    'scope' => $function['scope'] . $newSuffix,
                    'sourceScope' => $event['scope'] . $suffix,
                    'offset' => $sequence++,
                    'startOffset' => $event['offset'],
                    ...$binding,
                ];
            }
            $bodyScopes = [strtolower($function['scope']) => true];
            if ($closure !== null) {
                do {
                    $scopeCount = count($bodyScopes);
                    foreach ($closures as $nestedClosure) {
                        if ($bodyScopes[strtolower($nestedClosure['parent'])] ?? false) {
                            $bodyScopes[strtolower($nestedClosure['scope'])] = true;
                        }
                    }
                } while (count($bodyScopes) !== $scopeCount);
            }
            $body = [];
            foreach ($allEvents as $candidate) {
                if (($bodyScopes[strtolower($candidate['scope'])] ?? false)
                    || ($closure === null && str_starts_with(strtolower($candidate['scope']), strtolower($function['scope']) . '::closure'))
                ) {
                    if ($closure !== null && $candidate['kind'] === 'assignment'
                        && $candidate['offset'] === $closure['offset']
                        && isset($candidate['sourceScope'])
                    ) {
                        continue;
                    }
                    $body[] = $candidate;
                }
            }
            self::schedule($body, $allEvents, $functions, $closures, $callables, $newSuffix, [...$stack, $key], $sequence, $invocation, $result);
        }
    }

    /**
     * @param Cwe470NamedCall|Cwe470VariableCall $call
     * @param array{parameters: list<array{name: string, supported: bool}>, ...} $function
     * @return list<array{variable: string, expression: string, request: bool, variables: list<string>}>|null
     */
    private static function bindings(array $call, array $function): ?array
    {
        if ($call['arguments'] === null) {
            return null;
        }
        $bindings = [];
        $used = [];
        $named = false;
        foreach ($call['arguments'] as $index => $argument) {
            if ($argument['name'] === null && $named) {
                return null;
            }
            $parameter = $function['parameters'][$index] ?? null;
            if ($argument['name'] !== null) {
                $named = true;
                $parameter = null;
                foreach ($function['parameters'] as $candidate) {
                    if ($candidate['name'] === $argument['name']) {
                        $parameter = $candidate;
                    }
                }
            }
            if ($parameter === null || !$parameter['supported'] || in_array($parameter['name'], $used, true)) {
                return null;
            }
            $used[] = $parameter['name'];
            unset($argument['name']);
            $bindings[] = ['variable' => $parameter['name'], ...$argument];
        }

        return $bindings;
    }
}
