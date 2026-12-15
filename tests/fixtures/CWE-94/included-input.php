<?php

function includedInput(string $dynamicPath): void
{
    $messageFile = 'messages.out';
    if ($_GET['action'] === 'NewMessage') {
        $name = $_GET['name'];
        $message = $_GET['message'];
        $handle = fopen($messageFile, 'a+');
        fwrite($handle, "<b>$name</b> says '$message'<hr>\n"); // Report: Request input can contain PHP code.
        fclose($handle);
    } elseif ($_GET['action'] === 'ViewMessages') {
        include $messageFile;
    }

    require_once 'before.txt';
    file_put_contents('before.txt', $_POST['content']); // Report: The load is before the write.
    file_put_contents('after.txt', $_GET['content']); // Report: The load is after the write.
    require 'after.txt';
    $other = fopen('alias.txt', 'w');
    fputs($other, $_GET['content']); // Report: fputs is an alias of fwrite.
    include_once 'alias.txt';

    file_put_contents('unused.txt', $_GET['content']); // No report: No load matches.
    file_put_contents('different.txt', $_GET['content']); // No report: The path does not match.
    include 'another.txt';
    file_put_contents('fixed.txt', 'fixed text'); // No report: The content has no request input.
    include 'fixed.txt';
    file_put_contents($dynamicPath, $_GET['content']); // No report: The path is not fixed.
    $readOnly = fopen('readonly.txt', 'r');
    fwrite($readOnly, $_GET['content']); // No report: The stream is read-only.
    include 'readonly.txt';
    $closed = fopen('closed.txt', 'a');
    fclose($closed);
    fwrite($closed, $_GET['content']); // No report: The stream is closed.
    include 'closed.txt';
    $replaced = fopen('replaced.txt', 'a');
    $replaced = null;
    fwrite($replaced, $_GET['content']); // No report: The handle was replaced.
    include 'replaced.txt';
}

function separateWrite(): void
{
    file_put_contents('separate.txt', $_GET['content']); // No report: The load is in another function.
}

function separateLoad(): void
{
    include 'separate.txt';
}
