<?php

function generatedLoads(string $code): void
{
    file_put_contents('loaded.php', '<?php echo ' . $code); // Report: A later include uses this path.
    include 'loaded.php';
    file_put_contents('unloaded.php', '<?php echo ' . $code); // Report: No later include uses this path.
    require 'other.php';
    require 'before.php';
    file_put_contents('before.php', '<?php echo ' . $code); // Report: The load is before the write.
    file_put_contents('request.php', '<?php echo ' . $_GET['code']); // Report: Request input has priority.
    require_once 'request.php';
    file_put_contents('fixed.php', '<?php return 1;'); // Report: Fixed code has priority.
    include_once 'fixed.php';
    file_put_contents('closure.php', '<?php echo ' . $code); // Report: A different scope does not confirm the load.
    $callback = static function (): void {
        include 'closure.php';
    };
    file_put_contents('overwritten.php', '<?php echo ' . $code); // Report: A later write replaces the content.
    file_put_contents('overwritten.php', 'plain text');
    include 'overwritten.php';
    file_put_contents('latest.php', '<?php echo ' . $code); // Report: A later write replaces the content.
    file_put_contents('latest.php', '<?php print ' . $code); // Report: This write is loaded.
    require_once 'latest.php';
    file_put_contents('different.php', '<?php echo ' . $code); // Report: The later path is different.
    file_put_contents('other.php', 'text');
    include 'different.php';
    file_put_contents('nested.php', '<?php echo ' . (include 'nested.php')); // Report: The load is an argument.
    include $code;
}
