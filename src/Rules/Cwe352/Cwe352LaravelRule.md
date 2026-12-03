# CWE-352: Cross-site request forgery in Laravel routes

This rule reports Laravel routes that do not use recognised CSRF middleware.
It checks `get`, `head`, `post`, `put`, `patch`, `delete`, `options`, `any`,
`match`, `resource`, and `apiResource` route calls. It reports every checked route that
does not have recognised protection. Review low-probability reports too.

The rule gives reports high severity. It uses these probability scores:

- **85%** for a `post`, `put`, `patch`, or `delete` route with no middleware.
- **55%** for one of these routes with declared middleware that the rule does
  not recognize as CSRF protection.
- **45%** for a read-like route or a resource route.
- **35%** when the rule cannot resolve middleware or the methods in `match`.
- **35%** for an `apiResource` route.

Probability is an estimate of confidence. It is not a measured probability
of an attack.

Unsafe route:

```php
use Illuminate\Support\Facades\Route;

Route::post('/profile', [ProfileController::class, 'update']);
```

Protected route:

```php
Route::middleware('web')->post('/profile', [ProfileController::class, 'update']);
```

The rule recognizes `web` middleware, the Laravel
`VerifyCsrfToken` and `ValidateCsrfToken` middleware classes, and aliases
that you set in `phpstanCwe.cwe352MiddlewareAliases`. It checks middleware
on the route and in closure route groups. A recognised `withoutMiddleware()`
exclusion removes the matching protection. The rule does not start Laravel
or read the application's middleware configuration.

For a reported route with `auth:sanctum`, the report tip asks you to check
the Sanctum authentication and stateful middleware configuration. If the
route accepts session cookies, check that CSRF token validation applies and
that the route is not excluded. `auth:sanctum` alone does not establish
which authentication method the route accepts or whether CSRF protection
applies. The rule detects it only in middleware declarations that it can
read on the route or in closure route groups.

## Configuration

Include the individual configuration instead of `extension.neon`:

```neon
includes:
    - vendor/perturbatio/phpstan-cwe/config/cwe352-laravel.neon

parameters:
    phpstanCwe:
        cwe352MiddlewareAliases:
            csrf: App\Http\Middleware\VerifyCsrfToken
```

Set `phpstanCwe.minProbability` to filter reports. Its default is `0`.
Set a higher value only if you accept that lower-probability reports will
not appear.

### Suppress reports for a route file

**If you have checked** the CSRF protection for all routes in a file, you can
configure PHPStan to suppress CWE-352 reports for that file:

```neon
parameters:
    ignoreErrors:
        -
            identifier: phpstanCwe.cwe352
            path: routes/api.php
```

> [!WARNING]
> This would suppress all CWE-352 reports in the file, **including reports for routes without Sanctum** and routes that
> you add later. It does not check the middleware configuration. Review the file and its CSRF protection when they change.

## Known limitations

- The rule treats `web` as the standard Laravel web middleware group. It
  does not check whether the application changed that group.
- The rule does not inspect middleware classes or prove that custom middleware
  checks a CSRF token. Set aliases for custom CSRF middleware that you have
  reviewed.
- The rule reports dynamic route methods, route macros, and unresolved route
  groups at a low score when it can identify a possible registration.
  Unsupported routing APIs may not be recognised.
- The rule reports `GET`, `HEAD`, `OPTIONS`, `ANY`, resource, and API resource
  routes at lower scores. It cannot prove that a handler has no state changes.
- The rule does not inspect browser behaviour, token generation, or controller
  code. A route without recognised CSRF middleware can still have another
  protection. Review each finding.

Full explanation: https://cwe.mitre.org/data/definitions/352.html
