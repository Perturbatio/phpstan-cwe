<?php

declare(strict_types=1);

use Perturbatio\PhpstanCwe\Rules\Cwe352\LaravelCsrfScanner;
use PhpParser\ParserFactory;

covers(LaravelCsrfScanner::class);

function csrfScan(string $code, array $aliases = []): array
{
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse("<?php\n" . $code);

    return (new LaravelCsrfScanner($aliases))->scan(['routes.php' => $nodes ?? []]);
}

it('reports unprotected write routes and does not report recognised CSRF controls', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/open', fn () => null);
Route::post('/web', fn () => null)->middleware('web');
Route::middleware('web')->group(function () {
    Route::delete('/grouped', fn () => null);
});
Route::post('/verify-class', fn () => null)->middleware(\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class);
Route::put('/class', fn () => null)->middleware(\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class);
Route::patch('/alias', fn () => null)->middleware('csrf');
PHP, ['csrf' => 'App\Http\Middleware\VerifyCsrfToken']);

    expect($findings)->toBe(['routes.php' => [
        ['line' => 3, 'identity' => "post('/open')", 'probability' => 85],
    ]]);
});

it('does not scan a dynamic route registration chain as a second route', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
$method = 'post';
Route::$method('/dynamic', fn () => null)->post('/chained', fn () => null);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 4, 'identity' => 'dynamic route registration', 'probability' => 35],
    ]);
});

it('keeps the original registration when a route has a custom fluent method', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/original', fn () => null)->custom('/macro', fn () => null);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 3, 'identity' => "post('/original')", 'probability' => 35],
    ]);
});

it('checks every supported Laravel route method', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::get('/get', fn () => null);
Route::head('/head', fn () => null);
Route::post('/post', fn () => null);
Route::put('/put', fn () => null);
Route::patch('/patch', fn () => null);
Route::delete('/delete', fn () => null);
Route::options('/options', fn () => null);
Route::any('/any', fn () => null);
Route::match(['DELETE'], '/match', fn () => null);
Route::resource('/resource', UserController::class);
Route::apiResource('/api-resource', UserController::class);
PHP);

    expect(array_column($findings['routes.php'], 'probability'))->toBe([
        45, 45, 85, 85, 85, 85, 45, 45, 85, 45, 35,
    ])->and(array_column($findings['routes.php'], 'identity'))->toBe([
        "get('/get')",
        "head('/head')",
        "post('/post')",
        "put('/put')",
        "patch('/patch')",
        "delete('/delete')",
        "options('/options')",
        "any('/any')",
        "match('/match')",
        "resource('/resource')",
        "apiresource('/api-resource')",
    ]);
});

it('reports lower probability for read routes and known non-CSRF middleware', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::get('/read', fn () => null);
Route::post('/auth', fn () => null)->middleware('auth');
Route::resource('/users', UserController::class);
Route::apiResource('/api/users', UserController::class);
Route::match(['GET', 'HEAD'], '/match-read', fn () => null);
Route::match(['POST'], '/match-write', fn () => null)->middleware('auth');
PHP);

    expect(array_column($findings['routes.php'], 'probability'))->toBe([45, 55, 45, 35, 45, 55])
        ->and(array_column($findings['routes.php'], 'line'))->toBe([3, 4, 5, 6, 7, 8]);
});

it('reports uncertain middleware and dynamic match methods at a low probability', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/dynamic-middleware', fn () => null)->middleware($middleware);
Route::match($methods, '/dynamic-methods', fn () => null);
Route::post('/unknown-chain', fn () => null)->customMiddleware();
PHP);

    expect(array_column($findings['routes.php'], 'probability'))->toBe([35, 35, 35]);
});

it('does not mistake an unrelated configured middleware alias for CSRF protection', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/csrf-alias', fn () => null)->middleware('csrf');
Route::post('/auth-alias', fn () => null)->middleware('auth');
PHP, [
        'csrf' => '\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken',
        'auth' => '\Illuminate\Auth\Middleware\Authenticate',
    ]);

    expect($findings['routes.php'])->toBe([
        ['line' => 4, 'identity' => "post('/auth-alias')", 'probability' => 55],
    ]);
});

it('marks effective Sanctum authentication on route and group findings', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/direct', fn () => null)->middleware('auth:sanctum');
Route::post('/multiple', fn () => null)->middleware(['auth:web,sanctum']);
Route::middleware('auth:sanctum')->group(function () {
    Route::post('/inherited', fn () => null);
    Route::post('/excluded', fn () => null)->withoutMiddleware('auth:sanctum');
    Route::post('/protected', fn () => null)->middleware('web');
});
Route::group(['middleware' => 'auth:sanctum'], function () {
    Route::post('/attribute', fn () => null);
});
Route::middleware('auth:sanctum')->group($routes);
Route::middleware('auth:sanctum')->withoutMiddleware('auth:sanctum')->group($otherRoutes);
Route::post('/other', fn () => null)->middleware('auth:api');
Route::post('/substring', fn () => null)->middleware('auth:sanctum-other');
Route::post('/other-middleware', fn () => null)->middleware('other:sanctum');
Route::post('/unknown', fn () => null)->middleware($dynamic);
Route::post('/extra-colon', fn () => null)->middleware('auth:sanctum:other');
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 3, 'identity' => "post('/direct')", 'probability' => 55, 'usesSanctum' => true],
        ['line' => 4, 'identity' => "post('/multiple')", 'probability' => 55, 'usesSanctum' => true],
        ['line' => 6, 'identity' => "post('/inherited')", 'probability' => 55, 'usesSanctum' => true],
        ['line' => 7, 'identity' => "post('/excluded')", 'probability' => 85],
        ['line' => 11, 'identity' => "post('/attribute')", 'probability' => 55, 'usesSanctum' => true],
        ['line' => 13, 'identity' => 'dynamic route group', 'probability' => 35, 'usesSanctum' => true],
        ['line' => 14, 'identity' => 'dynamic route group', 'probability' => 35],
        ['line' => 15, 'identity' => "post('/other')", 'probability' => 55],
        ['line' => 16, 'identity' => "post('/substring')", 'probability' => 55],
        ['line' => 17, 'identity' => "post('/other-middleware')", 'probability' => 55],
        ['line' => 18, 'identity' => "post('/unknown')", 'probability' => 35],
        ['line' => 19, 'identity' => "post('/extra-colon')", 'probability' => 55],
    ]);
});

it('uses the URI argument when it identifies match routes', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::match(methods: ['PUT'], uri: '/update', action: fn () => null);
Route::match(['PATCH'], '/partial', fn () => null);
Route::match(['GET'], '/read', fn () => null);
Route::match($methods, '/unknown', fn () => null);
Route::match(['POST'], '/missing-action');
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 3, 'identity' => "match('/update')", 'probability' => 85],
        ['line' => 4, 'identity' => "match('/partial')", 'probability' => 85],
        ['line' => 5, 'identity' => "match('/read')", 'probability' => 45],
        ['line' => 6, 'identity' => "match('/unknown')", 'probability' => 35],
    ]);
});

it('applies nested group middleware and middleware exclusions', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::group(['middleware' => ['web']], function () {
    Route::post('/protected', fn () => null);
    Route::middleware('web')->withoutMiddleware('web')->group(function () {
        Route::post('/excluded', fn () => null);
    });
});
Route::middleware('web')->withoutMiddleware(\Illuminate\Foundation\Http\Middleware\ValidateCsrfToken::class)
    ->post('/excluded-class', fn () => null);
Route::middleware('web')->withoutMiddleware(\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class)
    ->post('/excluded-verify-class', fn () => null);
Route::middleware('web')->withoutMiddleware('verify')->post('/excluded-verify-alias', fn () => null);
Route::middleware('web')->withoutMiddleware('\\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken')
    ->post('/excluded-verify-slash', fn () => null);
Route::post('/backslash-web', fn () => null)->middleware('\\web');
Route::post('/uppercase-web', fn () => null)->middleware('\\WEB');
Route::middleware('WEB')->withoutMiddleware('web')->post('/excluded-uppercase-middleware', fn () => null);
Route::middleware('web')->withoutMiddleware('WEB')->post('/excluded-uppercase-exclusion', fn () => null);
PHP, ['verify' => '\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken']);

    expect($findings)->toBe(['routes.php' => [
        ['line' => 6, 'identity' => "post('/excluded')", 'probability' => 85],
        ['line' => 9, 'identity' => "post('/excluded-class')", 'probability' => 55],
        ['line' => 11, 'identity' => "post('/excluded-verify-class')", 'probability' => 55],
        ['line' => 13, 'identity' => "post('/excluded-verify-alias')", 'probability' => 55],
        ['line' => 14, 'identity' => "post('/excluded-verify-slash')", 'probability' => 55],
        ['line' => 18, 'identity' => "post('/excluded-uppercase-middleware')", 'probability' => 85],
        ['line' => 19, 'identity' => "post('/excluded-uppercase-exclusion')", 'probability' => 85],
    ]]);
});

it('supports named arguments and recognised middleware aliases', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route as LaravelRoutes;
LaravelRoutes::post(uri: '/open', action: fn () => null);
LaravelRoutes::post(uri: '/protected', action: fn () => null)->middleware('csrf');
PHP, ['csrf' => '\\Illuminate\\Foundation\\Http\\Middleware\\VerifyCsrfToken']);

    expect($findings)->toBe(['routes.php' => [
        ['line' => 3, 'identity' => "post('/open')", 'probability' => 85],
    ]]);
});

it('resolves an imported Route facade alias', function (): void {
    expect(csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route as LaravelRoutes;
LaravelRoutes::post('/aliased', fn () => null);
PHP))->toBe(['routes.php' => [
        ['line' => 3, 'identity' => "post('/aliased')", 'probability' => 85],
    ]]);
});

it('does not treat a local Route class or unrelated calls as Laravel routes', function (): void {
    expect(csrfScan(<<<'PHP'
class Route
{
    public static function post(string $uri, callable $action): void {}
}
$dynamicFacade::post('/dynamic', fn () => null);
Route::post('/local', fn () => null);
OtherRoute::post('/other', fn () => null);
PHP))->toBe([]);
});

it('ignores middleware helper calls but reports unresolved route groups', function (): void {
    expect(csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::middleware('web');
Route::group(['middleware' => 'web'], $callback);
Route::middleware('web')->group($callback);
Route::post('/missing-action');
PHP))->toBe(['routes.php' => [
        ['line' => 4, 'identity' => 'dynamic route group', 'probability' => 35],
        ['line' => 5, 'identity' => 'dynamic route group', 'probability' => 35],
    ]]);
});

it('reports dynamic registrations and incomplete middleware as uncertain', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
$method = 'post';
Route::$method('/dynamic', fn () => null);
Route::$method('/one-argument');
Route::post('/dynamic-chain', fn () => null)->$method();
Route::post('/dynamic-exclusion', fn () => null)->withoutMiddleware($middleware);
Route::group(['middleware' => $middleware], function () {
    Route::post('/unknown-group', fn () => null);
});
Route::custom('/macro', fn () => null);
Route::middleware(['csrf' => 'web'])->post('/keyed', fn () => null);
Route::middleware(['web', $dynamic])->post('/nested-dynamic', fn () => null);
PHP);

    expect(array_column($findings['routes.php'], 'probability'))->toBe([35, 35, 35, 35, 35, 35, 35])
        ->and(array_column($findings['routes.php'], 'identity'))->toBe([
            'dynamic route registration',
            "post('/dynamic-chain')",
            "post('/dynamic-exclusion')",
            "post('/unknown-group')",
            "custom('/macro')",
            "post('/keyed')",
            "post('/nested-dynamic')",
        ]);
});

it('reports dynamic registrations only when they have a handler', function (): void {
    expect(csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
$method = 'post';
Route::$method('/dynamic', fn () => null);
Route::$method('/incomplete');
PHP))->toBe(['routes.php' => [
        ['line' => 4, 'identity' => 'dynamic route registration', 'probability' => 35],
    ]]);
});

it('continues scanning a route chain after an unknown method call', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
$method = 'custom';
Route::post('/outer', fn () => null)->$method()->group(function () {
    Route::post('/nested', fn () => null);
});
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 5, 'identity' => "post('/nested')", 'probability' => 35],
    ]);
});

it('does not treat other group attributes as middleware', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::group(['prefix' => 'web'], function () {
    Route::post('/open', fn () => null);
});
Route::group(['web'], function () {
    Route::post('/numeric-key', fn () => null);
});
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 4, 'identity' => "post('/open')", 'probability' => 85],
        ['line' => 7, 'identity' => "post('/numeric-key')", 'probability' => 85],
    ]);
});

it('reports unresolved chained groups without reporting their route as registered', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::post('/grouped', fn () => null)->group($callback);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 3, 'identity' => 'dynamic route group', 'probability' => 35],
    ]);
});

it('does not treat reserved fluent methods as custom route registrations', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::name('name', 'extra');
Route::prefix('/prefix', 'extra');
Route::domain('domain', 'extra');
Route::where('id', '[0-9]+');
Route::whereNumber('id', 'extra');
Route::whereSlug('slug', 'extra');
Route::post('/named', fn () => null)
    ->name('named')
    ->prefix('/api')
    ->domain('example.com')
    ->where('id', '[0-9]+')
    ->whereNumber('id')
    ->whereSlug('slug');
Route::custom('/incomplete');
Route::custom(action: fn () => null);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 9, 'identity' => "post('/named')", 'probability' => 85],
    ]);
});

it('reports custom registrations with a null URI when the handler exists', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
Route::custom(null, fn () => null);
Route::custom('/missing-handler', null);
Route::custom('/uppercase-null-handler', NuLl);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 3, 'identity' => 'custom(\null)', 'probability' => 35],
    ]);
});

it('recognizes fully qualified facades without confusing namespaced Route classes', function (): void {
    $findings = csrfScan(<<<'PHP'
namespace App\Routes;
class Route {}
Route::post('/local', fn () => null);
\Illuminate\Support\Facades\Route::post('/facade', fn () => null);
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 5, 'identity' => "post('/facade')", 'probability' => 85],
    ]);
});

it('indexes and scans routes inside the global namespace block', function (): void {
    $findings = csrfScan(<<<'PHP'
namespace {
    class Route {}
    Route::post('/local', fn () => null);
    \Illuminate\Support\Facades\Route::post('/facade', fn () => null);
}
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 5, 'identity' => "post('/facade')", 'probability' => 85],
    ]);
});

it('uses namespaced class names when checking for a global Route class', function (): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
namespace {
    Route::post('/facade', fn () => null);
}
namespace App\Routes {
    class Route {}
}
PHP);

    expect((new LaravelCsrfScanner())->scan(['routes.php' => $nodes ?? []]))->toBe([
        'routes.php' => [
            ['line' => 3, 'identity' => "post('/facade')", 'probability' => 85],
        ],
    ]);
});

it('finds route declarations inside nested control-flow nodes', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
if (false) {
    Route::get('/not-taken', fn () => null);
} else {
    Route::post('/nested', fn () => null);
}
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 4, 'identity' => "get('/not-taken')", 'probability' => 45],
        ['line' => 6, 'identity' => "post('/nested')", 'probability' => 85],
    ]);
});

it('skips non-node entries in AST subnode lists', function (): void {
    $nodes = (new ParserFactory())->createForNewestSupportedVersion()->parse(<<<'PHP'
<?php
if (true) {
    \Illuminate\Support\Facades\Route::post('/nested', fn () => null);
}
PHP);
    $ifStatement = $nodes[0] ?? null;
    if (!$ifStatement instanceof \PhpParser\Node\Stmt\If_) {
        throw new RuntimeException('Expected an if statement.');
    }
    $ifStatement->stmts[] = 'not a node';

    expect((new LaravelCsrfScanner())->scan(['routes.php' => $nodes ?? []]))->toBe([
        'routes.php' => [
            ['line' => 3, 'identity' => "post('/nested')", 'probability' => 85],
        ],
    ]);
});

it('does not treat calls in control expressions as route registrations', function (): void {
    expect(csrfScan(<<<'PHP'
if (Other\Thing::post('/not-a-route', fn () => null)) {
}
PHP))->toBe([]);
});

it('resolves imported middleware class constants and normalized aliases', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as VerifyToken;
Route::post('/protected', fn () => null)->middleware(VerifyToken::class);
Route::post('/protected-uppercase', fn () => null)->middleware(VerifyToken::CLASS);
Route::post('/protected-alias', fn () => null)->middleware('verify');
Route::post('/excluded', fn () => null)->middleware('verify')->withoutMiddleware(
    'verify',
);
Route::middleware('web')->withoutMiddleware('\\Illuminate\Foundation\Http\Middleware\\VerifyCsrfToken')
    ->post('/excluded-slash', fn () => null);
Route::post('/not-csrf-suffix', fn () => null)->middleware('custom');
PHP, [
        'verify' => '\illuminate\foundation\http\middleware\verifycsrftoken',
        'custom' => 'App\CustomVerifyCsrfToken',
    ]);

    expect($findings['routes.php'])->toBe([
        ['line' => 7, 'identity' => "post('/excluded')", 'probability' => 85],
        ['line' => 10, 'identity' => "post('/excluded-slash')", 'probability' => 55],
        ['line' => 12, 'identity' => "post('/not-csrf-suffix')", 'probability' => 55],
    ]);
});

it('treats dynamic middleware class constants as uncertain', function (): void {
    $findings = csrfScan(<<<'PHP'
use Illuminate\Support\Facades\Route;
use Illuminate\Foundation\Http\Middleware\VerifyCsrfToken as VerifyToken;
$middlewareClass = VerifyToken::class;
$constantName = 'class';
Route::post('/dynamic-class', fn () => null)->middleware($middlewareClass::class);
Route::post('/dynamic-constant', fn () => null)->middleware(VerifyToken::{$constantName});
PHP);

    expect($findings['routes.php'])->toBe([
        ['line' => 6, 'identity' => "post('/dynamic-class')", 'probability' => 35],
        ['line' => 7, 'identity' => "post('/dynamic-constant')", 'probability' => 35],
    ]);
});

it('finds routes inside namespaced route providers', function (): void {
    $findings = csrfScan(<<<'PHP'
namespace App\Providers;
use Illuminate\Support\Facades\Route;
final class RouteProvider
{
    public function boot(): void
    {
        Route::post('/provider', fn () => null);
    }
}
PHP);

    expect($findings)->toBe(['routes.php' => [
        ['line' => 8, 'identity' => "post('/provider')", 'probability' => 85],
    ]]);
});
