<?php
// PDO MySQL over IPv6 fixture. Usage: pdo_mysql_v6 <ready-file>
$a = argv();
$port = intval(trim(file_get_contents($a[1])));
$db = new PDO('mysql:host=::1;port=' . $port . ';dbname=app', 'user', 'secret');
echo "PDO_V6_OK\n";
