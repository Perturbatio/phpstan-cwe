# isset.offset

PHPStan reports this error when an `isset()` check or a `??` expression
checks an array key that always exists or never exists.

Check the source of the array. Remove an unnecessary check or correct the
array key. If the key is optional, give the array type the correct optional
key.

https://phpstan.org/error-identifiers/isset.offset
