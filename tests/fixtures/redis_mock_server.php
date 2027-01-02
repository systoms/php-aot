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
$clientsMode = ($argv[2] ?? '') === 'clients';
$values = [];
for ($connectionIndex = 0; $connectionIndex < ($clientsMode ? 3 : 1); $connectionIndex++) {
    $client = stream_socket_accept($server, 60);
    if ($client === false) exit(2);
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
        if ($clientsMode && $command === 'CLUSTER' && strtoupper($args[1] ?? '') === 'SLOTS') {
            $ip = '127.0.0.1';
            $portText = (string) $port;
            $reply = "*1\r\n*3\r\n:0\r\n:16383\r\n*3\r\n\$" . strlen($ip) . "\r\n" . $ip . "\r\n:" .
                $portText . "\r\n\$4\r\nnode\r\n";
        } elseif ($clientsMode && $command === 'SENTINEL' &&
            strtoupper($args[1] ?? '') === 'GET-MASTER-ADDR-BY-NAME') {
            $ip = '127.0.0.1';
            $portText = (string) $port;
            $reply = "*2\r\n\$" . strlen($ip) . "\r\n" . $ip . "\r\n\$" .
                strlen($portText) . "\r\n" . $portText . "\r\n";
        } elseif ($command === 'MULTI') {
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
}

fclose($server);
