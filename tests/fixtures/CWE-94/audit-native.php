<?php

function auditNative(string $value, string $unknownPath, bool $condition): void
{
    $dynamic = $value;
    $code = '<?php echo ' . $dynamic;
    $copy = $code;
    file_put_contents('dynamic.php', $copy); // Report: The copy contains dynamic PHP.
    file_put_contents('loaded.php', '<?php echo ' . $value); // Report: The later load matches.
    require 'loaded.php';
    $request = $_POST['code'];
    file_put_contents('post.php', '<?php echo ' . $request); // Report: The request value is copied.
    file_put_contents('request.php', '<?php echo ' . $_REQUEST['code']); // Report: Request input is direct.
    file_put_contents('decoded.php', '<?php echo ' . base64_decode($value)); // Report: The value is decoded.
    file_put_contents('fixed.php', '<?php return 1;'); // Report: Fixed PHP needs review.
    $path = $condition ? 'one.php' : 'two.php';
    file_put_contents($path, '<?php echo ' . $value); // Report: Both paths end in PHP.
    include 'one.php';
    file_put_contents($unknownPath, '<?php echo ' . $value); // No report: The path is not known.
    file_put_contents('append.php', '<?php echo ' . $value); // Report: A later write prevents load matching.
    file_put_contents('append.php', ';', FILE_APPEND);
    include 'append.php';
    file_put_contents('metadata.php', '<?php echo ' . $value); // Report: Metadata is not a write event.
    chmod('metadata.php', 0600);
    include 'metadata.php';
    if ($condition) {
        file_put_contents('branch.php', '<?php echo ' . $value); // Report: Source order does not check branches.
    } else {
        include 'branch.php';
    }
}
