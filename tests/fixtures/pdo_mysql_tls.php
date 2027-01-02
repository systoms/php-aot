<?php
// PDO MySQL TLS fixture. Usage: pdo_mysql_tls <ready-file> [badca]
$a = argv();
$ready = $a[1];
$bad = isset($a[2]) && $a[2] === 'badca';
$port = intval(trim(file_get_contents($ready)));
$ca = $bad ? 'tests/_tls_certs/decoy.pem' : 'tests/_tls_certs/root.pem';
try {
    $pdo = new PDO('mysql:host=127.0.0.1;port=' . $port . ';dbname=test', 'user', 'pass', [
        PDO::MYSQL_ATTR_SSL_CA => $ca,
        PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true,
    ]);
    $row = $pdo->query('SELECT 1')->fetch(PDO::FETCH_NUM);
    echo 'PDO_MYSQL_TLS_OK:', $row[0], "\n";
} catch (PDOException $e) {
    echo 'PDO_MYSQL_TLS_FAIL:', $e->getMessage(), "\n";
    exit($bad ? 0 : 1);
}
if ($bad) { echo "PDO_MYSQL_TLS_BADCA_NOT_REJECTED\n"; exit(1); }
