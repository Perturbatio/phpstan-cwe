# CWE-94: Improper Control of Generation of Code

This rule reports supported calls that write identifiable PHP code to a known
`.php` path. The PHP configuration checks `file_put_contents()` and PHP request
superglobals. The Laravel configuration also checks `Storage::put()`,
supported filesystem `put()` calls, and
[Laravel request input](../../LaravelRequestInput.md). It also checks
supported Blade compilation when the output is written to a `.php` file.
It also reports request input written to a fixed native path when an
`include` or `require` uses the same path in the same scope. The path can
have any extension. This check supports `file_put_contents()` and
`fwrite()` or `fputs()` on a local handle from `fopen()`.
The rule gives each report the identifier `phpstanCwe.cwe94`.

| Severity | Probability | Content |
|----------|------------:|---------|
| High | 90% | PHP code contains request input or supported decoded data. |
| High | 90% | Request input is written to a file that is also included as PHP. |
| Medium | 75% | PHP code contains a dynamic value, and a later load matches the write path. |
| Medium | 50% | PHP code contains a dynamic value of unknown origin. |
| Low | 20% | The PHP code is fixed text. |

Probability is an estimate of confidence, not the chance of an attack.
The rule gives decoded data the high score even when its source is fixed.
Writing a PHP file does not show that the file is executed. A matching load in
source order does not prove that the same file is loaded or that either
statement runs. Review the file location and its use. A fixed string is
reported for review; the report does not show that the fixed code is unsafe.

## Examples

```php
file_put_contents('generated.php', '<?php echo ' . $_GET['code'] . ';'); // Report.
```

```php
file_put_contents('messages.out', $_GET['message']); // Report.
include 'messages.out';
```

PHP can execute PHP tags in an included file regardless of its extension.
The rule does not check whether request input actually contains such tags.

```php
$template = '{{ $name }} ' . $suffix;
file_put_contents('compiled.php', Blade::compileString($template)); // Report.
```

```php
file_put_contents('generated.php', '<?php echo ' . $code); // Report: 75%.
require 'generated.php';
```

```php
Storage::disk('local')->put('generated.php', '<?php echo ' . $code); // Report: 75%.
require Storage::disk('local')->path('generated.php');
```

Keep data separate from PHP code:

```php
file_put_contents('data.json', json_encode($_GET)); // No report.
```

Use a normal view for rendering:

```php
return view('profile', ['name' => $name]);
```

A plain-text template has no supported PHP-generating content:

```php
file_put_contents('message.php', Blade::compileString('Hello ' . $name)); // No report.
```

This does not show that an unknown template is safe.

## Configuration and ignore annotations

Use `config/cwe94.neon` for PHP checks or `config/cwe94-laravel.neon` for
PHP and Laravel checks. Do not include both files. The full `extension.neon`
enables the Laravel configuration. Set `phpstanCwe.minProbability` above `20`
to filter fixed-code reports. The default is `0`.

Use the [ignore annotation guide](../../Ignore/CweIgnore.md) to review and
suppress a finding with its fingerprint.

## Limitations

- The rule follows local assignments in source order. It checks possible
  values in conditional and null-coalescing expressions. It does not merge
  branches, repeat loops, follow values between functions, or follow captured
  values into closures. Nested assignments are not supported.
- Laravel checks include `Storage::put()` and `put()` on a recognised
  filesystem or adapter, including `Storage::disk()->put()` when PHPStan
  knows its return type.
- Blade checks include `Blade::compileString()` and `compileString()` on a
  recognised `BladeCompiler`. The input must be non-constant and contain a
  known PHP opening tag or a complete `{{ ... }}` or `{!! ... !!}` echo.
  The rule does not check other Blade directives or escaped echoes. It hides
  Blade comments and `@verbatim` blocks within each literal text fragment.
  It does not interpret Blade syntax across fragments, so it can miss code or
  report an echo inside a split comment or verbatim block. It does not
  compile templates. Unknown template content is not checked and may
  compile to PHP.
- For PHP-code-generation checks, the target path must resolve to fixed
  `.php` strings. For request input written to an included file, the path
  must be one fixed native path. Its extension does not matter. Dynamic paths
  are not checked.
- For PHP-code-generation checks outside Blade compilation, the content must
  contain an identifiable `<?php` or `<?=` tag in fixed text. Unknown
  content is not checked and may contain PHP code. The included-input check
  does not require an identifiable PHP tag.
- The decoded-data score covers `json_decode()`, `base64_decode()`,
  `urldecode()`, and `rawurldecode()`. It applies even when the input is
  fixed; decoding does not itself prove that data is untrusted. The rule
  does not track decoded data between functions or into captured closures.
- For the 75% dynamic-code score, load evidence is limited to a later
  `include`, `include_once`, `require`, or `require_once` in the same scope.
  For native writes, the load must use the same single fixed path. For
  `Storage::disk('name')->put()`, the load must use
  `Storage::disk('name')->path()` with the same fixed disk name and path.
  An intervening matching write prevents the earlier write from receiving
  the higher score. The rule does not resolve paths or check control flow,
  configuration changes, server routes, views, or other Storage forms.
  Includes can resolve through the PHP include path.
- For request input written to an included file, the include can be before or
  after the write in source order. The rule does not check whether either
  operation runs or whether a later write replaces the input. The match does
  not prove code execution.
- Stream checks follow a local variable assigned directly from `fopen()` with
  one fixed path and a known writable mode. They stop after the variable is
  replaced or passed directly to `fclose()`. They do not follow handle
  aliases, property or array handles, streams passed between functions, or
  changes to a handle through another variable. They do not check stream
  writes without a matching include.
- It does not check `eval()`, dynamic callables, or other stream writes. See
  [CWE-95](../Cwe95/Cwe95Rule.md) for `eval()` and
  [CWE-470](../Cwe470/Cwe470Rule.md) for dynamic callables and reflection.
- It does not accept a type or an input transformation as proof of safety.

Full explanation: https://cwe.mitre.org/data/definitions/94.html
