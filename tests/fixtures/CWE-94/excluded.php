<?php

function excludedOperations(string $value, callable $callback, object $object, $stream): void
{
    file_put_contents('generated.php', '<?php echo ' . $value); // Report: This is a supported write.
    eval($value); // No report: CWE-95 checks eval.
    $callback($value); // No report: This is a dynamic callable.
    $object->$value(); // No report: This is a dynamic method call.
    new ReflectionClass($value); // No report: This is reflection.
    fwrite($stream, '<?php echo ' . $value); // No report: The stream target is not known.
    create_function('', $value); // No report: This function is obsolete.
    preg_replace('/pattern/e', $value, 'text'); // No report: The modifier is obsolete.
    assert($value); // No report: String assertions are obsolete.
}
