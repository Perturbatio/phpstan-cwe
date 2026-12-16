<?php

function generatePhp(string $value, string $path): void
{
    file_put_contents('direct.php', '<?php echo ' . $_GET['code'] . ';'); // Report: Request input reaches PHP code.
    file_put_contents(data: "<?php echo $value;", filename: 'dynamic.php'); // Report: PHP code contains a dynamic value.
    file_put_contents('fixed.php', '<?php return 1;'); // Report: Fixed PHP code needs review.
    file_put_contents('short.php', '<?= ' . $value . ' ?>'); // Report: The short echo tag generates PHP.
    file_put_contents('data.json', json_encode($_GET)); // No report: This is not a PHP path.
    file_put_contents('text.php', 'Plain text'); // No report: The content has no PHP tag.
    file_put_contents($path, '<?php return 1;'); // No report: The path is not known.
    file_put_contents('unknown.php', $value); // No report: The content is not known.
    file_put_contents('false.php', '<?php-not-code'); // No report: This is not a PHP open tag.
    file_put_contents('reference.php', '<?php return 1;'); // Report: Fixed PHP code needs review.
    eval($value); // No report: CWE-95 checks eval.
}
