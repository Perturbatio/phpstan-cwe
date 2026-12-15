# argument.type

PHPStan reports this error when an argument does not have the type that a
parameter requires.

Check the source and the parameter contract. Pass a value of the required
type. Parser argument arrays are not always typed as lists. A helper that
accepts these arrays can process their values in iteration order.
For array shapes, check that the parameter describes the keys the function
uses. PHPStan can lose a literal key value when an array is changed.

https://phpstan.org/error-identifiers/argument.type
