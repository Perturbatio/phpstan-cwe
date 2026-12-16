# PHPStan CWE rules

[![PHP Composer](https://github.com/Perturbatio/phpstan-cwe/actions/workflows/php.yml/badge.svg)](https://github.com/Perturbatio/phpstan-cwe/actions/workflows/php.yml)
![Packagist Version](https://img.shields.io/packagist/v/Perturbatio/phpstan-cwe)

PHPStan CWE is a PHPStan extension. It reports possible security weaknesses
in PHP code and shows a severity, a probability score, a CWE reference, and a
stable error identifier for each finding.

The package requires PHP 8.3 or later and PHPStan 2.1 or later in the 2.x
series. Laravel is not required. Laravel-specific rules check supported
Laravel code when you use them.

Severity describes possible harm. The probability score estimates confidence
in the finding. It is not a measured probability of an attack. Each rule has
its own supported cases and limitations. Review its documentation before you
rely on a finding or treat the absence of a finding as proof of safety.
See the [rule documentation](src/Rules/) for supported cases and limitations.

---

## Installation

Install the package with Composer:

```sh
composer require --dev perturbatio/phpstan-cwe
```

Add the extension to your `phpstan.neon`. Set `paths` to the code you want
PHPStan to analyse. The full extension enables all rules, including the
Laravel-specific checks.

```neon
includes:
    - vendor/perturbatio/phpstan-cwe/extension.neon

parameters:
    level: 5
    paths:
        - app
        - routes
    phpstanCwe:
        cwe306CriticalOperations:
            - App\Actions\DeleteAccount::__invoke
```

Replace the example operation with an exact function or method that your
application requires callers to authenticate before it runs. The package
cannot choose critical operations safely for every application. If you leave
the list empty, CWE-306 reports a configuration error. See the
[CWE-306 Laravel rule document](src/Rules/Cwe306/Cwe306LaravelRule.md#configuration)
for wildcard patterns and other options.

Run PHPStan:

```sh
vendor/bin/phpstan analyse --configuration=phpstan.neon
```

The `auth` and `auth:sanctum` route middleware aliases are recognised by
default. `cwe306MiddlewareAliases` is for other aliases or an overridden
`auth` alias. `cwe306GlobalMiddleware` defaults to `null` (unknown); set it
only after you check the effective global middleware list.

`minProbability` defaults to `0`, so PHPStan reports findings at every
probability score. Raise it to filter lower-confidence findings.

## Configuration files

The default file (`vendor/perturbatio/phpstan-cwe/extension.neon`) enables all
rules.

To use one rule, include its public configuration file from `config/` instead
of `extension.neon`. For example, this file enables the PHP HTML rule:

```neon
includes:
    - vendor/perturbatio/phpstan-cwe/config/cwe79.neon
```

Use `config/cwe22.neon` for native PHP file functions. Use
`config/cwe22-laravel.neon` to also check Laravel request input and supported
Laravel filesystem calls. See the [CWE-22 rule document](src/Rules/Cwe22/Cwe22Rule.md)
for supported cases and known limits.

Rule configuration files are grouped as follows:

| Path                     | Purpose                                          |
|--------------------------|--------------------------------------------------|
| `extension.neon`         | Main entry point. Enables all rules.             |
| `config/cwe*.neon`       | Public entry points for individual rules.        |
| `config/parameters.neon` | Shared defaults and parameter schema.            |
| `config/rules/`          | Internal rule and collector service definitions. |

Use `config/cwe95.neon` to check PHP evaluation of PHP code including user provided input. Use
`config/cwe95-laravel.neon` to also check Laravel request input. See the
[CWE-95 rule document](src/Rules/Cwe95/Cwe95Rule.md) for ratings, limitations,
and fingerprint-based ignore annotations.

Use `config/cwe94.neon` to check writes of PHP code to known PHP file paths
and request input written to files that are included as PHP.
Use `config/cwe94-laravel.neon` to also check Laravel storage and request
input. See the [CWE-94 rule document](src/Rules/Cwe94/Cwe94Rule.md) for its
ratings and limitations.

Use `config/cwe98.neon` to check dynamic PHP include and require filenames.
See the [CWE-98 rule document](src/Rules/Cwe98/Cwe98Rule.md) for ratings and
limitations.

Use `config/cwe352-laravel.neon` to check Laravel routes for missing CSRF
middleware. The rule reports uncertain cases at a lower probability score.
See the [CWE-352 Laravel rule document](src/Rules/Cwe352/Cwe352LaravelRule.md)
for supported route forms and limitations.

Use `config/cwe470.neon` or `config/cwe470-laravel.neon` to check dynamic
class creation, variable function calls, dynamic method calls, callback helpers, supported reflection calls, and
class lookups that may trigger autoloading. See the [CWE-470 rule document](src/Rules/Cwe470/Cwe470Rule.md)
for supported flows and limitations.

If your project does not use Laravel, select the rules you need instead of
including the full extension.

> [!NOTE]
> This package *helps* you find common CWE risks in your code. Use its checks as part of a broader security review.

### Suppress reports from one rule while keeping all rules enabled

You cannot exclude a specific rule once loaded, so PHPStan still processes it. You can suppress the errors it produces.

In this case, add the following to your `phpstan.neon`

```neon
parameters:
    ignoreErrors:
        -
            identifier: phpstanCwe.cwe79 # ignore CWE-79 reports
```

This keeps all package rules enabled. A later version may add rules and
findings. Review the release notes when you upgrade.

### Setting Blade directories

The Blade rule scans `resources/views` and its child directories when the
directory exists. It runs when PHPStan analyses at least one PHP file.
Set other directories in `phpstan.neon` if necessary:

```neon
parameters:
    phpstanCwe:
        bladeDirectories:
            - resources/views
            - packages/shop/resources/views
```

Relative paths start at the current working directory. Set the list to
`[]` to stop the Blade scan.

To suppress a report for one Blade raw echo, put a Blade comment with the fingerprint from
the report tip immediately before it:

```blade
{{-- @phpstan-ignore phpstanCwe.cwe79.<fingerprint> (This value is trusted.) --}}
{!! $trustedHtml !!}
```

See the [shared ignore-annotation guide](src/Ignore/CweIgnore.md).

An ignore annotation with no matching raw echo gets a report. See the
[Blade rule document](src/Rules/Cwe79/Cwe79BladeRule.md) for the exact placement.

[More Information](docs/more-information.md)

For a step-by-step guide to adding a rule, see the
[CWE rule tutorial](docs/creating-a-cwe-rule.md).

Current rules implemented:

| CWE     | Description                                    |
|---------|------------------------------------------------|
| CWE-22  | Path traversal                                 |
| CWE-78  | Command injection                              |
| CWE-79  | Cross-site scripting (XSS)                     |
| CWE-89  | SQL injection                                  |
| CWE-94  | PHP code injection (write to file) |
| CWE-95  | PHP evaluation of user input                   |
| CWE-98  | Dynamic include/require filename               |
| CWE-306 | Missing authentication for critical operations |
| CWE-352 | Cross-site request forgery in Laravel routes    |
| CWE-470 | External input selects a class, function, or method |

Development of this package was made possible thanks to [LiberEat](https://libereat.com/)