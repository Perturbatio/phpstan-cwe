<?php

use Illuminate\Contracts\Filesystem\Filesystem as StorageDisk;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

function generateLaravelPhp(Request $request, StorageDisk $disk, Filesystem $files, object $other): void
{
    $code = '<?php echo ' . $request->input('code');
    file_put_contents('native.php', $code); // Report: Request input reaches generated code.
    Storage::put('storage.php', $code); // Report: The storage write uses request input.
    Storage::disk('local')->put('disk.php', $code); // Report: The disk write uses request input.
    $disk->put('contract.php', $code); // Report: The filesystem contract is supported.
    $files->put('filesystem.php', $code); // Report: The filesystem object is supported.
    Storage::put('data.json', $code); // No report: This is not a PHP path.
    $other->put('other.php', $code); // No report: The receiver is not a supported filesystem.
}
