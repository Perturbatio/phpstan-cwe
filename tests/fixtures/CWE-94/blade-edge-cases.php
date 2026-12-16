<?php

use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Storage;
use Illuminate\View\Compilers\BladeCompiler;

function bladeEdges(BladeCompiler $compiler, string $input, object $other): void
{
    $template = '{{ $name }} ' . $input;
    $copy = $template;
    file_put_contents('copy.php', $compiler->compileString(value: $copy));
    file_put_contents('raw.php', Blade::compileString(value: '<?php echo 1; ' . $input));
    file_put_contents('concat.php', 'prefix' . Blade::compileString('{{ $name }} ' . $input));
    $template = 'plain text ' . $input;
    file_put_contents('overwrite.php', Blade::compileString($template));
    file_put_contents('comment.php', Blade::compileString('{{-- {{ $name }} --}} ' . $input));
    file_put_contents('verbatim.php', Blade::compileString('@verbatim {{ $name }} @endverbatim ' . $input));
    file_put_contents('escaped-raw.php', Blade::compileString('@{!! $name !!} ' . $input));
    file_put_contents('unrelated.php', $other->compileString('{{ $name }} ' . $input));
    file_put_contents('not-php.txt', Blade::compileString('{{ $name }} ' . $input));
    $compile = Blade::compileString(...);
    $inner = static function () use ($template): void {
        file_put_contents('closure.php', Blade::compileString($template));
    };
    Storage::put('text.php', 'plain text');
    file_put_contents('other-static.php', OtherCompiler::compileString('{{ $name }} ' . $input));
    file_put_contents('interpolated.php', Blade::compileString("{{ 1 }} $input"));
}
