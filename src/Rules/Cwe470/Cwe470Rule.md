# CWE-470: Use of Externally-Controlled Input to Select Classes or Code

This first version checks dynamic class creation with `new`. It reports when a
supported request value selects the class, directly or through local
assignments. It also follows values captured by value with a closure `use`
list or an arrow function. It follows arguments to an immediately invoked
closure or arrow function, to a closure stored in a local variable, and to a
named function or supported method in the same file. These calls include
arguments unpacked from a literal array. Constructor arguments do not select
the class and are not checked.

The rule gives each report a **high** severity and a probability score of
**80**. Severity describes possible harm. Probability estimates confidence
in the finding; it is not a measured probability of an attack.

Unsafe PHP:

```php
$class = $_GET['class'];
new $class();
```

Use a fixed map of approved classes:

```php
$classes = ['report' => Report::class, 'sync' => Sync::class];
$class = $classes[$_GET['action']] ?? Report::class;
new $class();
```

The rule recognises this fixed map. Each map value and the fallback must be a
fixed `ClassName::class` expression. The map must be a literal array in the
lookup or a local variable assigned one literal array. For a local map, the
rule checks the file for changes, references, and other uses of the variable.
It does not check whether the listed classes are appropriate for the
application. A type check, `class_exists()`, or `is_callable()` does not prove
that a class is approved.

The PHP configuration checks `$_GET`, `$_POST`, `$_COOKIE`, and `$_REQUEST`.
The Laravel configuration also checks the sources in the
[shared Laravel input detector](../../LaravelRequestInput.md).

## Configuration

Use `config/cwe470.neon` for PHP request input. Use
`config/cwe470-laravel.neon` to also check Laravel request input. The full
extension enables the Laravel version. Set `phpstanCwe.minProbability` to
filter findings below a selected score. The default is `0`.

Each finding has the identifier `phpstanCwe.cwe470`. The
[ignore annotation guide](../../Ignore/CweIgnore.md) explains how to suppress
a checked finding with its fingerprint.

## Known limitations

- The rule checks class creation only. It does not check reflection, callback
  targets, method targets, class lookup, or autoloading.
- Fixed-map recognition requires a `??` fallback that is a fixed class name.
  Map values must be class constants, and keys must be literal strings or
  integers. It does not recognise string class names, dynamic keys in the map,
  spreads, references, `self::class`, `parent::class`, or `static::class`.
  A local map must have one unconditional assignment before the lookup.
  The rule rejects the map if its variable has any other use, if a variable
  with the same name is used elsewhere in the file, or if the file uses
  dynamic variables, `$GLOBALS`, `extract`, `eval`, or an include.
  Other allow-list forms are not recognised.
- It follows local assignments in source order. It does not merge branches or
  repeat loops. An assignment in a branch can hide input when the branch does
  not run.
- It copies by-value captures at the closure declaration. Arrow captures used
  only in a nested function are not followed through the outer arrow.
- It follows positional and named arguments to directly invoked anonymous
  functions, local closure variables and their copies, named functions, and
  supported methods in the same file. It follows unpacked arguments only from literal arrays
  with distinct literal keys. Numeric string keys and negative integer keys
  are not supported. It does not follow nested unpacking, array variables,
  variadic or reference parameters, return values, or values across files.
  It does not follow an assignment in an argument before it binds the parameters.
- For object calls and `self` calls, the method must be private or final, or
  its declaring class must be final. Other static calls need an explicit class
  name. The rule does not follow dynamic names, unresolved or polymorphic
  dispatch, magic methods, or calls to methods declared in another file.
- It follows local closure variable assignments and copies in source order. It
  does not follow closures passed as arguments or returned from calls, changes
  through aliases or `unset`, or closures stored in arrays or properties.
- Calls use separate state for each invocation. The rule stops at a
  recursive call or after eight nested calls. It checks function bodies
  in source order without checking whether a branch or call can run.
- A finding at a function sink combines the input paths from all supported
  calls. Its fingerprint changes when those paths change.
- It reads reference captures at calls through a local closure variable and at
  immediately invoked closures with no arguments. It does not follow writes
  through the reference back to the outer scope.
- It does not check whether a closure is called. A finding inside an unused
  closure still needs review.
- It does not track assignments to properties or individual array keys. An
  array key that contains request input can cause a report even when the
  selected value is fixed.
- It does not recognise all external sources or prove that unknown values are
  safe. It reports only input it can identify.
- The fingerprint includes the target and tracked input assignments. Changes
  to unsupported flows might not change it. Review annotations after changes
  to the flow.

Full explanation: https://cwe.mitre.org/data/definitions/470.html
