# CWE-22: Path traversal

This rule reports known request input in supported file paths. An attacker
may use path input to access a file outside the intended directory. The rule
reports with **high** severity and an **80%** probability score. Severity
describes possible harm. Probability describes confidence in this finding.
It is not a measured probability.

The rule checks PHP `$_GET`, `$_POST`, `$_COOKIE`, and `$_REQUEST` input. It
follows simple local assignments in source order.

Use `config/cwe22.neon` for native PHP file functions. It checks the path
arguments to `file_get_contents()`, `file_put_contents()`, `fopen()`,
`readfile()`, `unlink()`, `mkdir()`, `rmdir()`, `scandir()`, `copy()`,
`rename()`, and `move_uploaded_file()`.

Use `config/cwe22-laravel.neon` to also check Laravel request input. This
configuration checks the native PHP functions above and selected methods on
Laravel's `File` facade and `Illuminate\Filesystem\Filesystem` class:
`get()`, `sharedGet()`, `put()`, `append()`, `prepend()`, `delete()`,
`exists()`, `missing()`, `size()`, `lastModified()`, `type()`, `mimeType()`,
`copy()`, and `move()`. It also checks `response()->file()` when PHPStan knows
that the receiver is Laravel's response factory.

Unsafe PHP:

```php
$path = $_GET['file'];
file_get_contents(__DIR__ . '/files/' . $path);
```

Safe PHP with a fixed path:

```php
file_get_contents(__DIR__ . '/files/guide.txt');
```

Unsafe Laravel:

```php
File::get(request()->input('file'));
```

Laravel route parameters in literal routes with inline closures are also
request input. A `file_exists()` check does not stop path traversal. The check
only confirms that a path exists; it does not confirm that the path stays
inside an allowed directory.

Safe Laravel with a fixed path:

```php
File::get(base_path('resources/guide.txt'));
```

Use a fixed allow-list to select a path when a user must choose a file. This
rule does not yet prove that a map or other allow-list is safe. It can report
input that a correct allow-list constrains. Review such findings.

The rule does not treat a string type, `basename()`, or a fixed directory
joined to request input as protection. It does not report dynamic paths when
it cannot trace them to a supported request source. It does not check custom
filesystem wrappers, Laravel `Storage` disks, or file operations outside the
listed methods.

Assignments are tracked in source order. The rule does not merge branches,
repeat loops, or trace values between functions. It does not inspect custom
validation or sanitisation functions. A value from a supported request source
can still cause a report after these operations. The rule does not follow
values captured from an outer scope into a closure. Route parameter detection
covers literal route paths and inline closures. It does not follow controller
actions or dynamic route paths.

Full explanation: https://cwe.mitre.org/data/definitions/22.html
