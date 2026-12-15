<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Storage;

function auditBlade(Request $request, string $value, bool $condition): void
{
    file_put_contents('input.php', '<?php echo ' . $request->input('code')); // Report: Laravel input is direct.
    file_put_contents('get.php', '<?php echo ' . $request->get('code')); // Report: Laravel get is supported.
    $template = '{{ $name }} ' . $value;
    file_put_contents('direct.php', Blade::compileString($template)); // Report: The template variable is tracked.
    file_put_contents('trim.php', Blade::compileString(trim($template))); // No report: The call result is not tracked.
    $other = '{{ $other }} ' . $value;
    file_put_contents('coalesce.php', Blade::compileString($template ?? $other)); // Report: A possible template has a Blade echo.
    file_put_contents('ternary.php', Blade::compileString($condition ? $template : $other)); // Report: Both possible templates have Blade echoes.
    file_put_contents('mustache.php', Blade::compileString('Hello {{ $name }} ' . $value)); // Report: Blade compiles the echo.
    file_put_contents('comment.php', Blade::compileString('{{-- {{ $name }} --}} ' . $value)); // No report: This is a Blade comment.
    Storage::put('default.php', '<?php echo ' . $value); // Report: The default disk is not matched.
    include Storage::disk('local')->path('default.php');
    Storage::disk('local')->put('explicit.php', '<?php echo ' . $value); // Report: The default disk is not matched.
    include Storage::path('explicit.php');
    file_put_contents('split.php', Blade::compileString('{{-- ' . $value . ' {{ $name }} --}}')); // Report: A split comment is not recognised.
    file_put_contents('after-comment.php', Blade::compileString('{{-- note --}} {{ $name }} ' . $value)); // Report: The echo is outside the comment.
    $plain = 'plain ' . $value;
    file_put_contents('plain-choices.php', Blade::compileString($condition ? $plain : $plain)); // No report: Neither template has an echo.
    file_put_contents('condition.php', Blade::compileString($template ? $plain : $plain)); // No report: The condition is not output.
}
