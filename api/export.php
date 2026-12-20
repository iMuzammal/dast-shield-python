<?php
require_once dirname(__DIR__) . '/includes/storage.php';
require_once dirname(__DIR__) . '/includes/html_report.php';

$id = isset($_GET['id']) ? preg_replace('/[^a-fA-F0-9]/', '', (string)$_GET['id']) : '';
$format = strtolower((string)($_GET['format'] ?? 'html'));

if ($id === '') {
    http_response_code(400);
    echo 'Scan ID is required.';
    exit;
}

$scan = dast_get_scan_by_id($id);
if ($scan === null) {
    http_response_code(404);
    echo 'Scan report not found.';
    exit;
}

$safeHost = preg_replace('/[^a-zA-Z0-9.-]/', '_', (string)($scan['target']['hostname'] ?? 'report'));

if ($format === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="dast-report-' . $safeHost . '-' . $id . '.json"');
    echo json_encode($scan, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

header('Content-Type: text/html; charset=utf-8');
header('Content-Disposition: attachment; filename="dast-report-' . $safeHost . '-' . $id . '.html"');
echo dast_generate_html_report($scan);
