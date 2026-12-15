<?php

function assignedCode(string $value): void
{
    $input = $_GET['code'];
    $code = '<?php echo ' . $input . ';';
    file_put_contents('request.php', $code); // Report: Request input reaches generated code.
    $copy = $code;
    $code = 'plain text';
    file_put_contents('copy.php', $copy); // Report: The copy keeps the earlier value.
    file_put_contents('text.php', $code); // No report: The value was replaced.
    $dynamic = '<?php echo ' . $value;
    file_put_contents('dynamic.php', $dynamic); // Report: The code contains an unknown value.
    $append = '<?php echo ';
    $append .= $input;
    file_put_contents('append.php', $append); // Report: The concatenation uses request input.
    $unknown = $value;
    file_put_contents('unknown.php', $unknown); // No report: PHP code is not identifiable.
    $fixed = '<?php return 1;';
    $fixedCopy = $fixed;
    file_put_contents('fixed.php', $fixedCopy); // Report: Fixed code needs review.
    $transformed = hash('sha256', $copy);
    file_put_contents('hash.php', $transformed); // No report: The hash is not identifiable PHP code.
    $callback = function () use ($copy): void {
        file_put_contents('closure.php', $copy); // No report: Captured values are not followed.
    };
}
