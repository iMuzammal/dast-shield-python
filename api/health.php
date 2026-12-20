<?php
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

echo json_encode([
    'status' => 'ok',
    'service' => 'DAST Shield (PHP)',
    'phpVersion' => PHP_VERSION,
    'curlEnabled' => function_exists('curl_init'),
    'opensslEnabled' => function_exists('openssl_x509_parse'),
    'timestamp' => gmdate('c'),
]);
