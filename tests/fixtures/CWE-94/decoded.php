<?php

namespace Cwe94Decoded;

function urldecode(string $value): string
{
    return $value;
}

function decodedCode(string $value): void
{
    file_put_contents('json.php', '<?php echo ' . \json_decode($value)); // Report: JSON decoding is supported.
    file_put_contents('base64.php', '<?php echo ' . \base64_decode($value)); // Report: Base64 decoding is supported.
    file_put_contents('url.php', '<?php echo ' . \urldecode($value)); // Report: URL decoding is supported.
    file_put_contents('raw.php', '<?php echo ' . \rawurldecode($value)); // Report: Raw URL decoding is supported.
    $decoded = \base64_decode($value);
    $copy = $decoded;
    file_put_contents('copy.php', '<?php echo ' . $copy); // Report: The decoded value is copied.
    $decoded = $value;
    file_put_contents('replaced.php', '<?php echo ' . $decoded); // Report: The decoded value was replaced.
    file_put_contents('shadowed.php', '<?php echo ' . \Cwe94Decoded\urldecode($value)); // Report: This is not the global decoder.
    file_put_contents('closure.php', '<?php echo ' . (static fn () => \base64_decode($value))); // Report: The closure is not called.
    file_put_contents('source.php', '<?php echo ' . \base64_decode($_GET['code'])); // Report: Request input has priority.
    file_put_contents('fixed.php', '<?php echo ' . \base64_decode('MQ==')); // Report: Fixed decoded input gets the high score.
    file_put_contents('loaded.php', '<?php echo ' . \base64_decode($value)); // Report: Decoded data has priority over a load.
    require 'loaded.php';
}
