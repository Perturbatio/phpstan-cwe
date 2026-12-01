<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe22;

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
 * @phpstan-import-type Cwe22Event from Cwe22Collector
 * @phpstan-import-type Cwe22FlowEvent from Cwe22Collector
 * @implements Rule<CollectedDataNode>
 */
final class Cwe22Rule implements Rule
{
    private const string SEVERITY = 'high';

    public function __construct(private readonly int $minProbability = 0)
    {
        CweReport::isEnabled($minProbability, self::getProbability());
    }

    public static function getProbability(): int
    {
        return 80;
    }

    public function getNodeType(): string
    {
        return CollectedDataNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        /** @var array<string, list<Cwe22Event|null>> $phpEvents */
        $phpEvents = $node->get(Cwe22Collector::class);
        /** @var array<string, list<Cwe22Event|null>> $laravelEvents */
        $laravelEvents = $node->get(Cwe22LaravelCollector::class);

        return CweFileReports::forFiles(
            22,
            $this->minProbability,
            'the file path',
            [...array_keys($phpEvents), ...array_keys($laravelEvents)],
            CweIgnoreCollector::fromNode($node, 22),
            fn (string $file, CweFileReports $reports) => $this->reportsForFile(
                $file,
                [...($phpEvents[$file] ?? []), ...($laravelEvents[$file] ?? [])],
                $reports,
            ),
        );
    }

    /**
     * @param list<Cwe22Event|null> $events
     */
    private function reportsForFile(string $file, array $events, CweFileReports $reports): void
    {
        $expandedEvents = [];
        foreach ($events as $event) {
            if ($event !== null && $event['kind'] === 'many') {
                array_push($expandedEvents, ...$event['events']);
            } else {
                $expandedEvents[] = $event;
            }
        }

        $scopedEvents = [];
        foreach (ClosureScopeIsolation::isolate($expandedEvents, static fn (array $sink): int => $sink['startOffset']) as [$event, $isolatedScope]) {
            $event['scope'] = $isolatedScope;
            $scopedEvents[] = $event;
        }

        foreach (LocalAssignmentFlow::sinks($scopedEvents, $this->resolveRequest(...)) as [$event, $request]) {
            if (!$request) {
                continue;
            }

            $fingerprint = CweFingerprint::make(22, [
                $file,
                $event['scope'],
                $event['expression'],
            ]);
            $reports->add(
                $fingerprint,
                $event['offset'],
                $event['line'],
                'Request input is used in a file path. Select a path from a fixed allow-list, or ensure that the path cannot read a file outside of a fixed directory.',
                self::SEVERITY,
                self::getProbability(),
            );
        }
    }

    /**
     * @param Cwe22FlowEvent $event
     * @param array<string, bool> $variables
     */
    private function resolveRequest(array $event, array $variables): bool
    {
        $request = $event['request'];
        foreach ($event['variables'] as $variable) {
            $request = $request || ($variables[$variable] ?? false);
        }

        return $request;
    }
}
