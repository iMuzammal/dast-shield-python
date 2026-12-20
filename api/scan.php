<?php
header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
@set_time_limit(60);

function dast_json_out(int $status, $data): void
{
    http_response_code($status);
    $flags = JSON_UNESCAPED_SLASHES;
    if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
        $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
    }
    $json = json_encode($data, $flags);
    if ($json === false) {
        http_response_code(500);
        echo json_encode(['error' => 'Failed to encode scan response: ' . json_last_error_msg()]);
        exit;
    }
    echo $json;
    exit;
}

try {
    require_once dirname(__DIR__) . '/includes/scanner.php';
    require_once dirname(__DIR__) . '/includes/storage.php';

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        dast_json_out(405, ['error' => 'Method not allowed. Use POST.']);
    }

    $retryAfter = dast_check_rate_limit(25, 900);
    if ($retryAfter !== null) {
        dast_json_out(429, ['error' => "Rate limit exceeded. Please wait {$retryAfter} seconds before running another scan."]);
    }

    $rawBody = file_get_contents('php://input');
    $payload = json_decode($rawBody ?: '{}', true);
    if (!is_array($payload)) {
        dast_json_out(400, ['error' => 'Invalid JSON request body.']);
    }

    $url = isset($payload['url']) ? trim((string)$payload['url']) : '';
    $authorized = !empty($payload['authorized']);
    $crawlSite = !isset($payload['crawlSite']) ? true : (bool)$payload['crawlSite'];

    if (!$authorized) {
        dast_json_out(400, ['error' => 'Authorization confirmation is required. Please confirm you own or have permission to assess this target.']);
    }

    if ($url === '') {
        dast_json_out(400, ['error' => 'Target URL is required.']);
    }

    $result = dast_run_security_scan($url, $crawlSite, 8);
    dast_save_scan($result);
    dast_json_out(201, $result);
} catch (Throwable $e) {
    dast_json_out(400, ['error' => $e->getMessage()]);
}
