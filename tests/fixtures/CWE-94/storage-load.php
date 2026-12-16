<?php

use Illuminate\Support\Facades\Storage;

function storageLoads(string $code, string $disk): void
{
    Storage::disk('local')->put('loaded.php', '<?php echo ' . $code); // Report: A later load matches the disk and path.
    require Storage::disk('local')->path('loaded.php');
    Storage::disk(name: 'local')->put(path: 'named.php', contents: '<?php echo ' . $code); // Report: Named arguments match.
    include Storage::disk(name: 'local')->path(path: 'named.php');
    Storage::disk('local')->put('unloaded.php', '<?php echo ' . $code); // Report: No later load matches.
    Storage::disk('local')->put('other-disk.php', '<?php echo ' . $code); // Report: The disk does not match.
    require Storage::disk('other')->path('other-disk.php');
    Storage::disk('local')->put('native.php', '<?php echo ' . $code); // Report: A disk path is not a native path.
    include 'native.php';
    file_put_contents('reverse.php', '<?php echo ' . $code); // Report: A native path is not a disk path.
    include Storage::disk('local')->path('reverse.php');
    Storage::disk('local')->put('overwritten.php', '<?php echo ' . $code); // Report: A later write replaces the content.
    Storage::disk('local')->put('overwritten.php', 'plain text');
    require Storage::disk('local')->path('overwritten.php');
    Storage::disk('local')->put('request.php', '<?php echo ' . $_GET['code']); // Report: Request input has priority.
    include Storage::disk('local')->path('request.php');
    Storage::disk('local')->put('fixed.php', '<?php return 1;'); // Report: Fixed code has priority.
    include Storage::disk('local')->path('fixed.php');
    Storage::disk('local')->put('other-scope.php', '<?php echo ' . $code); // Report: A different scope does not confirm the load.
    $callback = static function (): void {
        require Storage::disk('local')->path('other-scope.php');
    };
    Storage::disk($disk)->put('dynamic-disk.php', '<?php echo ' . $code); // Report: The disk is unknown.
    require Storage::disk($disk)->path('dynamic-disk.php');
}
