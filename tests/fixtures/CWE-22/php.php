<?php

function checkNativePaths(string $path): void
{
    file_get_contents($_GET['path']);
    $path = $_POST['path'];
    file_put_contents($path, 'contents');
    fopen(__DIR__ . '/files/' . $_COOKIE['name'], 'r');
    file_get_contents(__DIR__ . '/files/guide.txt');
    $path = $_REQUEST['path'];
    $path = __DIR__ . '/files/guide.txt';
    unlink($path);
    copy(__DIR__ . '/files/source.txt', $_GET['target']);
    copy($_GET['source'], __DIR__ . '/files/target.txt');
    rename($_GET['old'], $_POST['new']);
    $object = new stdClass();
    $object->get($_GET['path']);
}
