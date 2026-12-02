# Tutorial: Add a CWE rule

This tutorial shows how to add a rule to this package. The example is CWE-22,
Path Traversal. You will build a PHP rule and a Laravel rule.

The rule will check whether request data can reach a file path. Start with a
small list of file operations. A rule must report only cases that its checks
support. It must not say that a value is safe because it has a string type.

Read [CWE-22 on MITRE](https://cwe.mitre.org/data/definitions/22.html) before
you choose what the rule checks. This tutorial explains the CWE-22 rule in
this package and shows how to extend it.

## 1. Choose what the rule will check

In this tutorial, a **source** is where a value comes from. A **sink** is
where the value can cause harm. Request data is a source. A file operation
that uses a path is a sink.

Write down the sources, sinks, protections, and limits before you write code.
For a first CWE-22 version, use a small scope:

| Part | First version |
|------|---------------|
| PHP sources | `$_GET`, `$_POST`, `$_COOKIE`, and `$_REQUEST` |
| PHP sinks | The path argument to selected functions, such as `file_get_contents()`, `file_put_contents()`, `fopen()`, and `unlink()` |
| Laravel sources | Supported input from `Illuminate\Http\Request`, the `request()` helper, and literal route parameters |
| Laravel sinks | Path arguments to selected `File` facade, filesystem, and response methods |
| Protection | A value selected from a fixed map of approved paths |
| Not a protection | A string type, `basename()`, or a fixed directory joined to untrusted input |

These are example limits. Check each function's arguments and each Laravel
method before you add it. Do not treat every method named `get()` or `delete()`
as a filesystem sink. Check the receiver type or resolve the facade name.

Unsafe PHP:

```php
$path = $_GET['file'];
file_get_contents(__DIR__ . '/files/' . $path);
```

Safer PHP:

```php
$files = [
    'guide' => __DIR__ . '/files/guide.txt',
    'help' => __DIR__ . '/files/help.txt',
];

$path = $files[$_GET['file']] ?? $files['guide'];
file_get_contents($path);
```

The current rule does not prove that a lookup in a fixed map is safe. It can
still report this example. Add allow-list support only when the rule can
verify that every selected path is fixed.

Unsafe Laravel:

```php
$path = request()->input('file');
File::get($path);
```

The Laravel rule checks selected `File` facade and
`Illuminate\Filesystem\Filesystem` methods. It also checks
`response()->file()` and literal route parameters in inline closures. It does
not check `Storage` disks. A `file_exists()` call does not make a path safe.

Use the same report severity and confidence policy as other package rules.
Severity describes possible harm. Probability describes confidence in the
finding. They are different values.

## 2. Add the rule files

Create these files:

```text
src/Rules/Cwe22/Cwe22Collector.php
src/Rules/Cwe22/Cwe22LaravelCollector.php
src/Rules/Cwe22/Cwe22Rule.php
src/Rules/Cwe22/Cwe22Rule.md
config/rules/cwe22.neon
config/rules/cwe22-laravel.neon
config/cwe22.neon
config/cwe22-laravel.neon
tests/Integration/Cwe22RuleTest.php
tests/fixtures/CWE-22/
```

Read [CWE-22 rule code](../src/Rules/Cwe22/) for the PHP and Laravel
collectors. Follow [CWE-89](../src/Rules/Cwe89/) for another example with
separate collectors. Follow [CWE-98](../src/Rules/Cwe98/) for an example that
tracks path-related values and assignments.

## 3. Collect PHP file operations

PHPStan calls a collector for each matching syntax node. A collector records
facts. It does not create a PHPStan error. Keep the pure PHP collector focused
on native PHP file functions.

Make the collector implement `Collector<Node, Cwe22Event|null>`. Add a typed
event for each assignment and each file operation. Include enough data to
connect the event to its file and function:

```php
/**
 * @phpstan-type Cwe22Assignment array{
 *     kind: 'assignment',
 *     scope: string,
 *     offset: int,
 *     startOffset: int,
 *     variable: string,
 *     request: bool,
 *     variables: list<string>
 * }
 * @phpstan-type Cwe22Sink array{
 *     kind: 'sink',
 *     scope: string,
 *     offset: int,
 *     startOffset: int,
 *     line: int,
 *     expression: string,
 *     request: bool,
 *     variables: list<string>
 * }
 */
```

In `processNode()`:

1. Return `null` for nodes that are not supported file operations
2. Resolve a function name with PHPStan's `ReflectionProvider`
3. Select the path argument by its position or supported named argument
4. Record request sources and local variable names in the path expression
5. Record the sink's line and position. The rule uses the line for its report

Add a path-specific source check if the shared `RequestInput` class does not
provide the checks you need. Do not reuse `RequestInput::inInclude()` without
review. That method has behaviour for include filenames, not all filesystem
paths. A source check can identify PHP superglobals and store variable names
for later analysis.

Start with assignments using `=` and `.=`, then use
`LocalAssignmentFlow::sinks()` in the rule to follow those assignments. State
the limits in the rule document. This flow follows source order. It does not
prove which branch runs.

## 4. Collect Laravel file operations

Keep Laravel checks in `Cwe22LaravelCollector`. This makes it possible to
enable the PHP rule without enabling framework-specific checks.

Use `LaravelRequestInput` to identify supported request input. Check Laravel
filesystem sinks by their resolved class or receiver type. In the current
rule, check the `File` facade, `Illuminate\Filesystem\Filesystem`, and
`Illuminate\Contracts\Routing\ResponseFactory`. Do not treat `Storage`,
custom filesystem adapters, or unrelated classes with the same method name
as supported sinks.

Store Laravel and PHP events in a compatible shape. Then one `Cwe22Rule` can
process both collectors. If the event shapes need to differ, keep their types
clear and convert them to a common shape inside the rule.

Test that the collector does not accept a same-named method on an unrelated
class. Also test facade aliases and named arguments if the rule supports them.
Do not treat every Laravel-looking method name as proof of a filesystem call.

## 5. Create reports

Make `Cwe22Rule` implement `Rule<CollectedDataNode>`. Read the events from
both collectors. Use `CweFileReports::forFiles()` to group reports by file.
Use `LocalAssignmentFlow::sinks()` to resolve simple local assignments.

For each supported unsafe path, make a fingerprint and call `$reports->add()`:

```php
$fingerprint = CweFingerprint::make(22, [
    $file,
    $event['scope'],
    $event['expression'],
]);

$reports->add(
    $fingerprint,
    $event['offset'],
    $event['line'],
    'Request input is used in a file path.',
    self::SEVERITY,
    self::getProbability(),
);
```

`CweFileReports` creates the shared report format, including the link to
`https://cwe.mitre.org/data/definitions/22.html`, the identifier
`phpstanCwe.cwe22`, and the metadata. It also applies the minimum probability
setting and fingerprint-based ignore annotations.

Do not lower probability just because the value passes through a function.
Lower it only when the rule has a documented reason. Do not call a value safe
unless the rule can prove that it comes from a fixed set of approved paths.

## 6. Register each implementation

Create one service file for each collector. Follow the structure in
`config/rules/cwe89.neon` and `config/rules/cwe89-laravel.neon`.

The public PHP-only file should include:

```neon
includes:
    - parameters.neon
    - rules/cwe22.neon
```

The Laravel file should include:

```neon
includes:
    - parameters.neon
    - rules/cwe22-laravel.neon
```

Add the Laravel collector service file to `extension.neon` if the full
extension is meant to enable Laravel rules. The `Cwe22LaravelCollector`
extends the PHP collector and also checks native PHP file operations.
Therefore, do not register both collectors when the Laravel
implementation is enabled.

Keep `config/cwe22.neon` and `config/cwe22-laravel.neon` available so users
can select the PHP or Laravel implementation.

## 7. Test both implementations

Put unsafe and safe examples in separate fixture files under
`tests/fixtures/CWE-22/`. Add Pest tests for each collector and rule.

For the PHP rule, test:

- Request input passed directly to each supported sink
- Request input passed through a local variable
- A fixed path that does not cause a report
- Fixed ternary and `match` results that select only fixed paths
- An unknown dynamic path and any documented edge cases

For the Laravel rule, test the supported request methods, each supported
filesystem sink, a safe fixed path, and an unrelated class with the same
method name.

Check the full report contract: CWE number, severity, probability, MITRE URL,
`phpstanCwe.cwe22` identifier, and sink line. Add an integration test that
loads each public configuration file and analyses its fixture. This confirms
that the collectors and rule are registered together.

Run the test suite and project checks:

```sh
composer test -- --no-tia
composer format
composer analyse
```

## 8. Document the rule

In `Cwe22Rule.md`, use plain language. Use the same class name and document
name. State:

- Which sources and sinks the rule checks
- Which fixed-path patterns it recognises
- The severity and probability scores, with their meanings
- Unsafe and safe PHP examples
- Unsafe and safe Laravel examples
- Known limits, including flows, branches, custom filesystem adapters, and
  unrecognised protections
- The full MITRE CWE link

Update the README with a short link to the rule document and its configuration
files. Keep the rule inventory concise.

## 9. Review the result

Before you finish, confirm that every supported case has a test and every
unsupported case appears in the known limits. If the rule cannot show why a
path is unsafe, do not report it as a definite vulnerability. If the source or
sink is unknown, make the report language and probability reflect that
uncertainty.
