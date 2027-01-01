<?php

function handleCommand(&$values, $args)
{
    $command = strtoupper($args[0] ?? '');
    $key = $args[1] ?? '';
    if ($command === 'PING') return "+PONG\r\n";
    if ($command === 'SET') { $values[$key] = $args[2] ?? ''; return "+OK\r\n"; }
    if ($command === 'GET') {
        $value = $values[$key] ?? null;
        return $value === null ? "\$-1\r\n" : '$' . strlen($value) . "\r\n" . $value . "\r\n";
    }
    if ($command === 'INCRBY') {
        $values[$key] = (string) ((int) ($values[$key] ?? 0) + (int) ($args[2] ?? 0));
        return ':' . $values[$key] . "\r\n";
    }
    if ($command === 'DEL') {
        $deleted = 0;
        foreach (array_slice($args, 1) as $deleteKey) {
            if (array_key_exists($deleteKey, $values)) { unset($values[$deleteKey]); $deleted++; }
        }
        return ':' . $deleted . "\r\n";
    }
    return "-ERR unsupported test command\r\n";
}

$server = stream_socket_server('tcp://127.0.0.1:0', $errorCode, $errorMessage);
if ($server === false) exit(1);
$address = stream_socket_get_name($server, false);
$port = (int) substr($address, strrpos($address, ':') + 1);
file_put_contents($argv[1], (string) $port);
$client = stream_socket_accept($server, 10);
if ($client === false) exit(2);
$values = [];
$inTransaction = false;
$queued = [];

while (true) {
    $header = fgets($client);
    if ($header === false) break;
    $count = (int) substr(trim($header), 1);
    $args = [];
    for ($i = 0; $i < $count; $i++) {
        $length = (int) substr(trim(fgets($client)), 1);
        $value = '';
        while (strlen($value) < $length + 2) {
            $chunk = fread($client, $length + 2 - strlen($value));
            if ($chunk === false || $chunk === '') exit(3);
            $value .= $chunk;
        }
        $args[] = substr($value, 0, $length);
    }

    $command = strtoupper($args[0] ?? '');
    if ($command === 'MULTI') {
        $inTransaction = true;
        $reply = "+OK\r\n";
    } elseif ($command === 'EXEC') {
        $replies = [];
        foreach ($queued as $queuedCommand) $replies[] = handleCommand($values, $queuedCommand);
        $reply = '*' . count($replies) . "\r\n" . implode('', $replies);
        $queued = [];
        $inTransaction = false;
    } elseif ($inTransaction && $command !== 'DISCARD') {
        $queued[] = $args;
        $reply = "+QUEUED\r\n";
    } elseif ($command === 'DISCARD') {
        $queued = [];
        $inTransaction = false;
        $reply = "+OK\r\n";
    } elseif ($command === 'QUIT') {
        fwrite($client, "+OK\r\n");
        break;
    } else $reply = handleCommand($values, $args);
    if (fwrite($client, $reply) !== strlen($reply)) break;
}

fclose($client);
fclose($server);
