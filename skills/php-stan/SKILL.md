---
name: php-stan
description: "Use this skill for PHPStan code analysis. Trigger whenever you see a PHPStan error, warning, or notice in a PHP file. This skill is for PHP code only.
---

Known error index - update this index with new errors and add the information specific to it in a separate file in skills/php-stan/errors/ with the same name as the error identifier. Use the error identifier to search for the error in the PHPStan documentation: https://phpstan.org/error-identifiers/

| Error identifier | path | description |
|------------------|------|------------|
| `isset.offset` | `errors/isset.offset.md` | An array key check is always true or always false. |
| `booleanAnd.alwaysFalse` | `errors/booleanAnd.alwaysFalse.md` | Both conditions cannot be true at the same time. |
| `argument.type` | `errors/argument.type.md` | An argument does not match the parameter type. |
