<?php

declare(strict_types=1);

namespace Perturbatio\PhpstanCwe\Rules\Cwe470;

use PhpParser\Node;
use PHPStan\Analyser\Scope;
use PHPStan\Collectors\Collector;
use PHPStan\Node\FileNode;

/** @implements Collector<FileNode, list<int>> */
final class FixedClassMapCollector implements Collector
{
    public function getNodeType(): string
    {
        return FileNode::class;
    }

    public function processNode(Node $node, Scope $scope): array
    {
        return [...FixedClassMap::verifiedLookups($node->getNodes()), ...FixedMethodMap::verifiedLookups($node->getNodes())];
    }
}
