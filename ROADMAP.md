# Roadmap

## CWE rule work
### CWE-470: Use of Externally-Controlled Input to Select Classes or Code ('Unsafe Reflection')

#### Current state

The rule checks supported class creation, function calls, method calls,
callback helpers, reflection calls, and class lookups. The PHP configuration
checks PHP request input. The Laravel configuration also checks supported
Laravel request input. The full extension enables the Laravel configuration.
The [rule document](src/Rules/Cwe470/Cwe470Rule.md) lists the supported
patterns, protections, and limits.

The rule checks callback selectors unpacked from supported literal arrays.
It can follow helper arguments into supported same-file callback bodies.
It does not unpack array variables item by item. When a helper call has one
unpacked array variable, it can report tracked request input in the whole
array at 50% probability. Input in a forwarded argument can cause this report.
Array item changes and references can cause missed or outdated reports.

#### Future implementation plan

Extend the rule to report other cases where external input selects a class or
code to run. Use the shared request-input and flow helpers where they apply.
Do not treat a type check as proof that a value is safe.

Keep a pattern catalogue for the supported PHP syntax and functions. Give each
pattern a stable name and record:

- The syntax or function to check
- The argument that can select a class or code target
- The effect of that target, such as creating an object or calling a function
- The allow-list checks that the pattern can verify
- The known limits and required tests

Group patterns by their effect. Keep each group small so a new pattern does not
require changes to unrelated groups. Use shared source tracking, protection
checks, and report creation where they apply.

| Pattern group | First patterns to assess |
|---------------|--------------------------|
| Class selection and creation | More class-creation patterns and verified allow-lists |
| Function and method selection | More callable forms and verified map forms |
| Property and parameter selection | `ReflectionProperty` and `ReflectionParameter`; confirm that each use can select code or cause a security impact before reporting it |
| Class lookup and autoloading | Additional operations that can call an autoloader |

Build the rule in these stages:

1. Extend fixed-map and allow-list recognition only when the rule can prove
   that it selects from a fixed set. See the
   [rule document](src/Rules/Cwe470/Cwe470Rule.md) for the supported maps.
2. Extend flow tracking for unsupported calls and flow paths where the rule
   can support them. Keep facts separate for each scope and call. Document
   paths that remain unsupported; do not treat them as safe.
3. Extend function and method selection to additional supported forms. Do not
   treat `is_callable()` or `method_exists()` as proof that a target is approved.
4. Assess reflection property and parameter access. Add a pattern only when
   its effect is within CWE-470 and the rule can explain the risk.
5. Extend class lookup and autoloading checks to other operations. Track
   autoloader effects separately from object creation and function calls.
6. Add tests and documentation for each new pattern and configuration.
   Test an unsafe value, a fixed target, a relevant allow-list, and a similar
   unsupported case. Test that the Laravel version recognises supported request
   input and that the PHP version does not require Laravel.

Keep one CWE-470 report format and error identifier for these patterns. State
the severity, probability, CWE link, report line, and known limits for each
finding. Severity describes possible harm. Probability describes confidence
in the finding.

#### Function and method target detection plan

These checks are separate from tracking an argument into a method. They check
the value that selects the function or method to call.

1. Extend callback checks to other callable and argument forms. Follow
   arguments into callback bodies only when the target is known.
2. Use the shared request source and flow checks. Recognise an allow-list only
   when the rule can verify every possible target. `is_callable()`,
   `method_exists()`, and a type check do not prove that a target is approved.
3. Give each pattern a reason that identifies the selected target. Keep the
   CWE-470 identifier, report format, and fingerprint annotations. Include
   the pattern and target in the fingerprint.
4. Test PHP and Laravel request input, fixed targets, supported allow-lists,
   local and cross-scope flows, shadowed function names, named arguments,
   unrelated receivers, and unsupported dynamic values. Check the report line,
   metadata, fingerprint changes, and both configurations. Document each
   pattern's limits before it is enabled.

   #### Safe array-variable unpacking

   This work is planned. The rule does not yet resolve array-variable items.

   1. Track each supported array item at the time the array is assigned. A later
      change to a source variable must not change the stored item facts.
   2. Track supported array copies and known-key changes with PHP value and key
      rules. Do not keep precise facts after a change, reference, escape, or
      operation that the rule cannot track safely.
   3. Use the resolved callback item for callback selection. Use the other
      resolved items to follow arguments into supported same-file callback bodies.
      Do not report a callback only because a forwarded item contains input.
   4. For unresolved forms, consider a lower-probability report only when the
      rule can identify request input. Explain that input in another item can
      cause a false positive. Do not treat an unreported array as safe.
   5. Test assignments, copies, key order, named and numeric keys, changes,
      unsets, references, scopes, closures, callback-body flow, and unsupported
      forms. Check PHP and Laravel sources, report scores, filters, and ignore
      annotations. Document the forms that remain unsupported.

   #### Reflection

Extend reflection receiver and constructor argument tracking only where the
rule can identify the selected target. Assess property and parameter metadata
selection and access separately. See the rule document for the current limits.

#### ReflectionProperty
The rule already checks the class selector for a lookup that can trigger
autoloading. Assess property selection and `getValue()` and `setValue()`
separately before adding reports for those operations.

#### ReflectionParameter
The rule already checks a class selector in a supported literal callable array
for a lookup that can trigger autoloading. Assess function and parameter
selection separately before adding reports for those values.

### Samples:

#### Unsafe:

Direct user input to class name:

```php
// unsafe: direct user input to class name
$action = $_POST['action'] ?? '';
if (!class_exists($action)) { // The lookup can trigger autoloading.
    http_response_code(400);
    exit('Invalid action');
}
$handler = new $action();
$handler->run();
```

user-controlled input influences which file the autoloader attempts to include:

```php
// unsafe: direct user input to class name
spl_autoload_register(function ($class) {
    require $class . '.php';
});

class_exists($_GET['class']); // the second parameter (autoload) of class_exists() is true by default, which triggers the autoloader
```

```php
// unsafe: direct user input to class name
$action = $_POST['action'] ?? '';
if (!class_exists($action)) { // The lookup can trigger autoloading.
    http_response_code(400);
    exit('Invalid action');
}
$handler = new $action();
$handler->run();
```

Direct dynamic class instantiation with user input:

```php
// Unsafe: user input selects the class name
$class = $_GET['adapter'];
$adapter = new $class();
$adapter->handle();
```

Dynamic method call on an object or class:

```php
// Unsafe: user input selects the method to invoke
$method = $_POST['action'];
$controller->$method();
```

Dynamic static method or function dispatch:

```php
// Unsafe: user input controls a static call target
$class = $_POST['service'];
$method = $_POST['method'];
$class::$method();
```

Callback invocation from request data:

```php
// Unsafe: user input controls the callback function
$callback = $_GET['callback'];
if (is_callable($callback)) {
    $callback();
}
```

Instantiating after reflection without a strict allowlist:

```php
// Risky: ReflectionClass inspects an untrusted class name, then creates an instance
$className = $_GET['provider'] ?? '';
if (class_exists($className)) {
    $ref = new ReflectionClass($className);
    if ($ref->isInstantiable()) {
        $instance = $ref->newInstance();
    }
}
```

Default $autoload = true triggers autoloaders on untrusted strings:

```php
// unsafe: class_exists defaults to $autoload = true and can invoke autoloader logic
$type = $_GET['type'] ?? '';
if (class_exists($type)) {
    $obj = new $type();
}
```

Checking instanceof only after instantiation:

```php
// Risky: object is already constructed before instanceof runs
$class = $_GET['service'] ?? '';
$service = new $class();
if (!$service instanceof ServiceInterface) {
    throw new RuntimeException('Invalid service');
}
```

Here, `new $class()` runs `__construct()` before `instanceof` rejects the object


#### *probably* safe:
These examples show possible protections. The rule does not verify every
allow-list form shown here. See the rule document for the forms it accepts.

Fixed map lookup before instantiation:

```php
// Probably safe: input is a key mapped to a known class
$map = [
    'csv' => CsvExporter::class,
    'json' => JsonExporter::class,
];
$format = $_GET['format'] ?? 'csv';
if (isset($map[$format])) {
    $exporter = new $map[$format]();
    $exporter->export($data);
}
```

Explicit allowlist with type or interface check:

```php
// Probably safe: class must appear in a hardcoded list and match an interface
$allowed = [ReportJob::class, SyncJob::class];
$jobClass = $_POST['job'] ?? '';
if (in_array($jobClass, $allowed, true) && is_a($jobClass, RunnableJob::class, true)) {
    $job = new $jobClass();
    $job->run();
}
```

Static class and method calls:

```php
// Probably safe: static call to a known class and method
$class = 'MyService';
$method = 'processData';
if (class_exists($class) && method_exists($class, $method)) {
    $class::$method();
}
```

Reflection guarded by an interface check before instantiation:

```php
// Safer: checks interface and whether it's instantiable before creating the object
$className = $_POST['formatter'] ?? '';
if (class_exists($className)) {
    $ref = new ReflectionClass($className);
    if ($ref->implementsInterface(FormatterInterface::class) && $ref->isInstantiable()) {
        $formatter = $ref->newInstance();
    }
}
```

```php
// even safer
// the better way to handle this is to use a fixed map or a service to resolve it
// and don't use an actual class name from user input, use an identifier or key that maps to a known class
$formatterKey = $_POST['formatter'] ?? '';
$formatterMap = [
    'json' => JsonFormatter::class,
    'xml' => XmlFormatter::class,
];
// this could be wrapped in a service or factory that resolves the formatter based on a key, rather than instantiating directly from user input
if (isset($formatterMap[$formatterKey]) && class_exists($formatterMap[$formatterKey], true)) {
    $formatterClass = $formatterMap[$formatterKey];
    $formatter = new $formatterClass();
    $formatter->format($data);
}
```

Note: even with an interface check, if $className comes from user input, autoloading or constructors can still matter if unverified classes exist in your application or vendor tree.

Disabling autoload ($autoload = false) limits lookup to already-loaded classes:

```php
// Lower risk: skips autoloader execution, though already-loaded classes still match
$type = $_GET['type'] ?? '';
if (class_exists($type, false) && is_subclass_of($type, BaseHandler::class)) {
    $obj = new $type();
}
```
#### Interface and Type Check Edge Cases

Checking an interface on a class string before instantiation:
```php
// Guarded: verifies interface implementation before creating the object
$workerClass = $_POST['worker'] ?? '';
if (is_a($workerClass, WorkerInterface::class, true)) {
    $worker = new $workerClass();
    $worker->execute();
}
```