<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Storage;
use Illuminate\View\Compilers\BladeCompiler;

function compileTemplates(Request $request, BladeCompiler $compiler, string $value, object $other): void
{
    $template = '@if (true) {{ $name }} @endif ' . $request->input('suffix');
    $compiled = Blade::compileString($template);
    file_put_contents('compiled.php', $compiled); // Report: Request input reaches compiled PHP.
    Storage::put('storage.php', $compiler->compileString('{{ $name }} ' . $value)); // Report: Dynamic Blade is written.
    file_put_contents('direct.php', Blade::compileString('{!! $name !!}' . $value)); // Report: Dynamic Blade is written.
    file_put_contents('plain.php', Blade::compileString('plain text ' . $value)); // No report: No supported Blade code.
    file_put_contents('escaped.php', Blade::compileString('@{{ $name }} ' . $value)); // No report: The echo is escaped.
    file_put_contents('unknown.php', Blade::compileString($value)); // No report: Template content is unknown.
    file_put_contents('other.php', $other->compileString('{{ $name }} ' . $value)); // No report: The receiver is unrelated.
    $unused = Blade::compileString('{{ $name }} ' . $value); // No report: The result is not written.
    file_put_contents('fixed.php', Blade::compileString('{{ $name }}')); // No report: The template is fixed.
}
