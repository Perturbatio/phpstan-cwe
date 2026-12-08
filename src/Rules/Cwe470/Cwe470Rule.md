# CWE-470: Use of Externally-Controlled Input to Select Classes or Code

The rule checks dynamic class creation with `new`, variable function calls,
dynamic method calls, callback helpers, and supported reflection calls. It reports when a supported request value selects the target,
directly or through local assignments. It also follows values captured by value with a closure `use`
list or an arrow function. It follows arguments to an immediately invoked
closure or arrow function, to a closure stored in a local variable, and to a
named function or supported method in the same file. These calls include
arguments unpacked from a literal array. Constructor arguments do not select
the class and are not checked.

The function pattern checks the callable expression, not its arguments. It
does not report the creation of a first-class callable. A call to a fixed
function does not become a finding when its arguments contain request input.

The rule checks the callable argument of `call_user_func`,
`call_user_func_array`, `forward_static_call`, and
`forward_static_call_array`. It checks positional and named callback
arguments, including arguments unpacked from a supported literal array. For
a literal two-item callable array, it checks the class or object and the
method separately. For supported callback selectors, input in forwarded
arguments does not select the callback.

When the only helper argument is an unpacked array variable, the rule checks
the tracked facts for the whole variable. It does not check the individual
items. It can report known request input even when the input is only a
forwarded argument. It does not report an unknown array without tracked
request input. A lack of a report does not mean that the callback is safe.

The rule also follows helper arguments into supported same-file functions,
methods, and local closure variables when the target can be resolved.

For object and nullsafe calls, the method pattern checks the dynamic method
name. For static calls, it checks the dynamic class and method names separately.
Input in call arguments does not select the target. A static call can give
two reports when input selects both the class and method. The rule does not
report first-class callable creation. It follows call arguments into a
same-file method when PHPStan identifies the possible method names and the
receiver and dispatch meet the limits below.

For `ReflectionClass`, the rule checks `newInstance`, `newInstanceArgs`, and
`newInstanceWithoutConstructor`. For `ReflectionFunction` and
`ReflectionMethod`, it checks `invoke` and `invokeArgs`. It follows the
reflection object through supported assignments and calls. It reports at the
invocation, not at the reflection constructor. It checks the class, function,
or method selectors in the reflection constructor, not the invocation
arguments. It recognises positional and named constructor arguments.

The rule also checks the class selector in `ReflectionClass`,
`ReflectionMethod`, and `ReflectionProperty` constructors. For
`ReflectionParameter`, it checks the class selector in a literal callable
array such as `[$class, 'method']`. It reports at the constructor when request
input selects the class. The lookup can trigger autoloading, even when there
is no invocation. It does not report a method selector at the constructor.
The rule can report both the lookup and a later invocation. These reports
have different fingerprints because they describe different effects.

The rule checks the class selector in the built-in `class_exists`,
`interface_exists`, `trait_exists`, `enum_exists`, `is_a`, and
`is_subclass_of` functions. It reports when the lookup can trigger
autoloading. It accepts positional and named arguments. It does not report
when the autoload option is known to be false. For `is_a`, string input is
disabled by default. For `is_subclass_of`, string input is enabled by
default. An unknown option can cause a report.

The rule gives each report a **high** severity. The probability score is
**80**, except for the whole-variable check of a single unpacked helper
argument, which has a score of **50**. Severity describes possible harm.
Probability estimates confidence in the finding; it is not a measured
probability of an attack.

Unsafe PHP:

```php
$class = $_GET['class'];
new $class();

$function = $_GET['action'];
$function();

\call_user_func($_GET['action']);

$method = $_GET['action'];
$controller->$method();

$class = $_GET['class'];
$class::$method();

$reflection = new ReflectionFunction($_GET['action']);
$reflection->invoke();

class_exists($_GET['class']);
new ReflectionClass($_GET['class']);
```

Use a fixed map of approved classes:

```php
$classes = ['report' => Report::class, 'sync' => Sync::class];
$class = $classes[$_GET['action']] ?? Report::class;
new $class();

$actions = ['sync' => 'syncRecords', 'report' => 'makeReport'];
$function = $actions[$_GET['action']] ?? 'makeReport';
$function();

$methods = ['show' => 'showReport', 'sync' => 'syncRecords'];
$method = $methods[$_GET['action']] ?? 'showReport';
$controller->$method();

$reflection = new ReflectionClass($classes[$_GET['action']] ?? Report::class);
$reflection->newInstance();

class_exists($classes[$_GET['action']] ?? Report::class);
```

The rule recognises the fixed class map. Each map value and the fallback must be a
fixed `ClassName::class` expression. The map must be a literal array in the
lookup or a local variable assigned one literal array. For a local map, the
rule checks the file for changes, references, and other uses of the variable.
It does not check whether the listed classes are appropriate for the
application. A type check, `class_exists()`, or `is_callable()` does not prove
that a class is approved.
For function and method names, the rule also accepts a map with literal string values and
a literal string fallback. The map can be inline or in a local variable. The
same checks for changes and other uses apply to local maps. This protection
applies to function, method, and callback selection, not class selection. The
rule does not check whether the listed functions or methods are appropriate
for the application.

The PHP configuration checks `$_GET`, `$_POST`, `$_COOKIE`, and `$_REQUEST`.
The Laravel configuration also checks the sources in the
[shared Laravel input detector](../../LaravelRequestInput.md).

## Configuration

Use `config/cwe470.neon` for PHP request input. Use
`config/cwe470-laravel.neon` to also check Laravel request input. The full
extension enables the Laravel version. Set `phpstanCwe.minProbability` to
filter findings below a selected score. The default is `0`.
For example, a minimum of `51` filters out the 50% whole-array reports.

Each finding has the identifier `phpstanCwe.cwe470`. The
[ignore annotation guide](../../Ignore/CweIgnore.md) explains how to suppress
a checked finding with its fingerprint.

## Known limitations

- The lookup report means that autoloading may occur. The rule does not know
  whether the class is already loaded or what an autoloader does. The same
  class selector can produce both a lookup report and an invocation report.
- For `ReflectionParameter`, the callable array must have exactly two items
  with integer keys `0` and `1`, written explicitly or implied by their
  positions. Array variables, string or dynamic keys, repeated keys,
  references, and spreads are not supported. The rule does not check other
  callable forms for autoloading.
- The rule does not check autoload effects of all other operations. It does not
  report constructor-only `ReflectionFunction`, property-name, parameter-name,
  or method-name lookup.
- Callback helper calls support unpacking from literal arrays with distinct
  literal keys, including nested literal arrays and numeric string keys.
  Negative integer keys and references are not supported. When the call has
  one argument and that argument unpacks a simple variable, the rule checks
  the whole variable at 50%. It does not do this whole-variable check for
  multiple arguments, properties, or dynamic variables. The check cannot
  distinguish a callback from a forwarded argument, so a safe callback can
  cause a report. Array item writes, unsets, reference changes, and other
  unsupported flows can cause missed or outdated reports. The rule does not
  unpack the array variable or follow its items into callback bodies.
  For a literal callable array, the rule separates the class and method only
  when the array has exactly two items with integer keys `0` and `1`. For
  other array forms, it checks the full expression; input in a key can cause
  a report. It follows helper arguments only into known same-file functions, supported
  methods in literal callable arrays, and local closure variables. The
  `_array` helpers require a literal argument array. It checks built-in
  helpers, not shadowed functions.
- Function-name, method-name, and callback maps must use a `??` fallback and
  literal string values and fallback. Keys must be literal strings or
  integers. The local-map checks and limitations are the same as for class
  maps below. Other function, method, and callback allow-lists are not
  verified. A `method_exists()` or `is_callable()` check does not prove that
  a target is approved.
- Lookup calls and reflection constructors with unpacked arguments are not
  checked for autoloading. Dynamic function and constructor names are not
  resolved. The rule can report input tracked through an object variable even
  when the object already exists. It does not check whether a lookup result
  is used. It checks recognised built-in functions, not shadowed functions.
- Reflection invocation requires a receiver with one known built-in reflection
  class. The rule does not recognise subclasses, uncertain receiver types,
  dynamic invocation method names, or first-class callable creation. Unpacked
  reflection constructor arguments use the general input check; it can report
  input that does not select a target. It does not follow reflection objects
  returned from functions or stored in properties.
- Fixed class maps are recognised in supported class lookup selectors,
  including `ReflectionClass`, `ReflectionMethod`, `ReflectionProperty`, and
  `ReflectionParameter` constructors. For reflection invocation reports, maps
  in `ReflectionMethod` and `ReflectionFunction` selectors are not verified
  and can cause a report for an input key. Object variables can also contain
  input from their construction arguments and cause a report. A type check
  does not prove that the target is approved.
- The function pattern does not track closure values passed through arguments
  or return values. Other function allow-list forms are not verified.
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
  its declaring class must be final. For dynamic method names, PHPStan must
  identify at most 16 possible literal string names. For a dynamic static
  class, it must identify one literal class name. The receiver must have one
  known class. The rule does not follow unresolved or polymorphic dispatch,
  magic methods, or calls to methods declared in another file. It checks each
  resolved method as a possible target without correlating it with the
  selected map key.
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
  selected value is fixed, unless the rule verifies the map for that target.
- It does not recognise all external sources or prove that unknown values are
  safe. It reports only input it can identify.
- The fingerprint includes the target and tracked input assignments. Changes
  to unsupported flows might not change it. Review annotations after changes
  to the flow.

Full explanation: https://cwe.mitre.org/data/definitions/470.html
