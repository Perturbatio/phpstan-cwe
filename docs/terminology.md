Terms by topic, with simple definitions and PHP examples where useful

1. Core detection terminology

| Term                | Meaning                                                                        |
|---------------------|--------------------------------------------------------------------------------|
| Source              | Where potentially untrusted data enters an application                         |
| Sink                | A function or operation where untrusted data could cause a security problem    |
| Taint               | A marker indicating that data originates from an untrusted source              |
| Taint propagation   | How tainted data moves through variables, functions and expressions            |
| Taint tracking      | Following data from its source to its destination                              |
| Sanitisation        | Modifying input to remove or neutralise potentially dangerous content          |
| Validation          | Checking that input meets expected rules or constraints                        |
| Sanitiser           | A function that makes data safe for a particular use                           |
| Source-to-sink path | The route data takes from an input source to a potentially dangerous operation |
| Data flow           | The movement of data through a program                                         |
| Control flow        | The order in which program statements and branches execute                     |
| Trust boundary      | A point where data moves between trusted and untrusted parts of a system       |

Example:

```php
$code = $_GET['code']; // Source
eval($code);           // Sink
```

Here, `$_GET['code']` is the source, `eval()` is the sink, and the data flowing between them is `tainted`.

2. Taint analysis terminology

| Term                       | Meaning                                                                          |
|----------------------------|----------------------------------------------------------------------------------|
| Taint source               | A function, variable or operation that introduces untrusted data                 |
| Taint sink                 | An operation that could become vulnerable when it receives tainted data          |
| Taint propagation rule     | A rule describing how taint transfers between variables or expressions           |
| Taint sanitiser            | A function recognised as making data safe for a particular sink                  |
| Taint escape               | A mechanism that makes data safe for a particular context, such as HTML or SQL   |
| Taint removal              | Marking data as no longer tainted after an accepted sanitisation operation       |
| Taint assignment           | Propagating taint when one variable is assigned to another                       |
| Interprocedural analysis   | Tracking data across function or method boundaries                               |
| Intraprocedural analysis   | Tracking data within a single function or method                                 |
| Context-sensitive analysis | Considering how a function is called when analysing its behaviour                |
| Path-sensitive analysis    | Considering conditional branches when determining whether a vulnerability exists |
| Flow-sensitive analysis    | Considering how variable values change throughout execution                      |
| Alias analysis             | Identifying variables or references that point to the same underlying data       |

For example, taint propagation should recognise this:
```php
$code = $_GET['code'];
$newCode = $code;
$finalCode = "return $newCode;";
eval($finalCode);
```

The original taint must propagate through all three variables.

3. Vulnerability detection terminology

| Term               | Meaning                                                                                                  |
|--------------------|----------------------------------------------------------------------------------------------------------|
| CWE                | Common Weakness Enumeration. A classification system for software weaknesses                             |
| CVE                | Common Vulnerabilities and Exposures. Identifies publicly disclosed vulnerabilities in specific products |
| CWE mapping        | Associating a detected issue with an appropriate CWE identifier                                          |
| SAST               | Static Application Security Testing. Analysing source code without executing the application             |
| DAST               | Dynamic Application Security Testing. Testing an application while it is running                         |
| SCA                | Software Composition Analysis. Identifying vulnerable or risky third-party dependencies                  |
| Security rule      | A detection rule designed to identify a particular security weakness                                     |
| Detection pattern  | A code structure or behaviour that a rule looks for                                                      |
| Vulnerability sink | A potentially dangerous operation that can trigger a vulnerability                                       |
| Exploitability     | How practically usable a vulnerability is by an attacker                                                 |
| Attack surface     | The parts of an application that an attacker can interact with                                           |
| False positive     | A reported finding that is not actually a vulnerability                                                  |
| False negative     | A real vulnerability that the detection tool fails to identify                                           |
| True positive      | A correctly identified vulnerability                                                                     |
| True negative      | Correctly identifying code that is not vulnerable                                                        |

4. Code analysis terminology

These terms are particularly relevant when implementing custom PHPStan rules.

| Term                     | Meaning                                                                               |
|--------------------------|---------------------------------------------------------------------------------------|
| AST                      | Abstract Syntax Tree. A structured representation of source code                      |
| AST node                 | An individual element in the AST, such as a function call, assignment or variable     |
| Parser                   | A component that converts source code into a structured representation                |
| Symbol                   | A reference to a variable, function, method, class or other named element             |
| Scope                    | The context in which variables and other symbols are available                        |
| Type inference           | Determining the type of an expression without requiring an explicit type declaration. |
| Reflection               | Inspecting information about classes, methods and functions                           |
| Control-flow graph (CFG) | A representation of the possible execution paths through code                         |
| Data-flow graph (DFG)    | A representation of how data moves between program operations                         |
| Call graph               | A representation of which functions and methods can call each other                   |
| Code normalisation       | Converting code into a consistent representation for comparison                       |
| Code fingerprint         | A hash or identifier representing a particular piece of code or finding               |

5. Suppression and finding management terminology

These terms are particularly relevant fingerprint-based ignore directives.

| Term                       | Meaning                                                                                    |
|----------------------------|--------------------------------------------------------------------------------------------|
| Finding                    | A security issue identified by a detection rule                                            |
| Suppression                | Preventing a finding from being reported                                                   |
| Ignore directive           | A source-code annotation telling the analyser to ignore a finding                          |
| False-positive suppression | Suppressing a finding that has been reviewed and determined not to be vulnerable           |
| Accepted risk              | A genuine security risk that an organisation has consciously decided to accept             |
| Fingerprint                | A unique identifier used to recognise a particular finding                                 |
| Finding identity           | The information used to determine whether two findings represent the same underlying issue |
| Stale suppression          | An ignore directive that no longer corresponds to an existing finding                      |
| Suppression invalidation   | Making an existing suppression ineffective because its underlying finding has changed      |
| Baseline                   | A recorded set of existing findings used as a reference for future analysis                |
| Deduplication              | Identifying and combining duplicate findings                                               |
| Triage                     | Reviewing and prioritising findings                                                        |
| Remediation                | Fixing an identified vulnerability                                                         |
| Risk acceptance            | Formally accepting responsibility for leaving a vulnerability unresolved                   |

- False positive: The finding was never a real vulnerability.
- Accepted risk: The finding is real, but the organisation has decided not to fix it.
- Suppression: The mechanism used to prevent a finding from appearing in reports.

6. Common security mitigation terminology

| Term             | Meaning                                                                                                |
|------------------|--------------------------------------------------------------------------------------------------------|
| Escaping         | Encoding special characters so they cannot be interpreted as executable syntax in a particular context |
| Parameterisation | Separating data from executable instructions, such as using prepared SQL statements                    |
| Allowlisting     | Only permitting explicitly approved values                                                             |
| Blocklisting     | Rejecting known dangerous values                                                                       |
| Encoding         | Transforming data into a representation suitable for a particular context                              |
| Input validation | Checking that supplied data conforms to expected formats and constraints                               |
| Output encoding  | Encoding data before displaying or using it in a particular output context                             |
| Least privilege  | Giving code and users only the permissions they need                                                   |
| Defence in depth | Using multiple security controls rather than relying on one                                            |

One important point: sanitisation, escaping and validation are not interchangeable. For example, HTML escaping does not
make data safe to pass to eval().

7. Practical example: putting the terminology together
   Consider this PHP code:

```php
   $code = $_GET['code'];
   $newCode = "return $code;";
   eval($newCode);
```

How a SAST tool would analyse it

1. Source -
   `$_GET['code']` introduces untrusted input.

2. Taint propagation -
   The input is assigned to `$code` and interpolated into `$newCode`.

3. Sink -
   `eval()` executes the resulting string as PHP code.

4. Detection -
   The rule identifies a source-to-sink path.

5. CWE mapping -
   The finding is classified as CWE-95.

6. Fingerprinting -
   The tool generates an identifier for the finding, including its security-relevant data flow.

7. Suppression -
   A developer can suppress the finding with an appropriate ignore directive and reason.

8. The most important terms to know:
   | Priority Term              | Why it matters                             |
   |----------------------------|--------------------------------------------|
   | 1 Source                   | Identifies where untrusted data enters     |
   | 2 Sink                     | Identifies where vulnerabilities can occur |
   | 3 Taint                    | Tracks untrusted data                      |
   | 4 Taint propagation        | Follows data through code                  |
   | 5 Sanitiser                | Identifies security mitigations            |
   | 6 Data flow                | Connects sources and sinks                 |
   | 7 AST                      | Provides the structure for code analysis   |
   | 8 Interprocedural analysis | Tracks data across functions               |
   | 9 Control-flow graph       | Helps understand execution paths           |
   | 10 False positive          | Measures detection accuracy                |
   | 11 False negative          | Measures missed vulnerabilities            |
   | 12 CWE mapping             | Classifies findings                        |
   | 13 Fingerprint             | Identifies individual findings             |
   | 14 Suppression             | Controls which findings are ignored        |
   | 15 Stale suppression       | Identifies outdated ignore decisions       |

>[!TIP]
> A SAST security rule identifies a **source**, follows **tainted** data through the application, looks for
> a dangerous **sink**, checks whether appropriate mitigations exist, and produces a finding with a CWE classification.