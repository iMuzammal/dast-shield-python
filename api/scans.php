<?php
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__) . '/includes/storage.php';

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$id = isset($_GET['id']) ? preg_replace('/[^a-fA-F0-9]/', '', (string)$_GET['id']) : '';

if ($method === 'GET') {
    if ($id !== '') {
        $scan = dast_get_scan_by_id($id);
        if ($scan === null) {
            http_response_code(404);
            echo json_encode(['error' => 'Scan report not found.']);
            exit;
        }
        echo json_encode($scan, JSON_UNESCAPED_SLASHES);
        exit;
    }

    echo json_encode(dast_list_scans_summary(), JSON_UNESCAPED_SLASHES);
    exit;
}

if ($method === 'DELETE' || ($method === 'POST' && ($_GET['action'] ?? '') === 'delete')) {
    if ($id === '') {
        http_response_code(400);
        echo json_encode(['error' => 'Scan ID is required.']);
        exit;
    }
    $deleted = dast_delete_scan_by_id($id);
    if (!$deleted) {
        http_response_code(404);
        echo json_encode(['error' => 'Scan report not found.']);
        exit;
    }
    echo json_encode(['deleted' => true, 'id' => $id]);
    exit;
}

http_response_code(405);
echo json_encode(['error' => 'Method not allowed.']);
