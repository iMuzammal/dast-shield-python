<?php
/**
 * Persistent JSON Scan History & File-Backed Rate Limiter
 */

define('DAST_DATA_DIR', dirname(__DIR__) . '/data');
define('DAST_SCANS_FILE', DAST_DATA_DIR . '/scans.json');
define('DAST_RATE_FILE', DAST_DATA_DIR . '/ratelimit.json');
define('DAST_MAX_HISTORY', 100);

function dast_ensure_data_dir(): void
{
    if (!is_dir(DAST_DATA_DIR)) {
        @mkdir(DAST_DATA_DIR, 0755, true);
    }
    if (!file_exists(DAST_SCANS_FILE)) {
        @file_put_contents(DAST_SCANS_FILE, '[]', LOCK_EX);
    }
}

function dast_read_all_scans(): array
{
    dast_ensure_data_dir();
    $raw = @file_get_contents(DAST_SCANS_FILE);
    if ($raw === false || $raw === '') {
        return [];
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? $decoded : [];
}

function dast_write_all_scans(array $scans): void
{
    dast_ensure_data_dir();
    $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES;
    if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
        $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
    }
    $json = json_encode(array_values($scans), $flags);
    if ($json !== false) {
        @file_put_contents(DAST_SCANS_FILE, $json, LOCK_EX);
    }
}

function dast_save_scan(array $scan): array
{
    $scans = dast_read_all_scans();
    array_unshift($scans, $scan);
    if (count($scans) > DAST_MAX_HISTORY) {
        $scans = array_slice($scans, 0, DAST_MAX_HISTORY);
    }
    dast_write_all_scans($scans);
    return $scan;
}

function dast_list_scans_summary(): array
{
    $scans = dast_read_all_scans();
    $summary = [];
    foreach ($scans as $s) {
        $summary[] = [
            'id' => $s['id'] ?? '',
            'scannedAt' => $s['scannedAt'] ?? '',
            'durationMs' => $s['durationMs'] ?? 0,
            'hostname' => $s['target']['hostname'] ?? '',
            'finalUrl' => $s['target']['finalUrl'] ?? '',
            'httpStatus' => $s['target']['httpStatus'] ?? 0,
            'score' => $s['stats']['score'] ?? 0,
            'grade' => $s['stats']['grade'] ?? 'F',
            'riskLevel' => $s['stats']['riskLevel'] ?? 'Unknown',
            'counts' => $s['stats']['counts'] ?? [],
        ];
    }
    return $summary;
}

function dast_get_scan_by_id(string $id): ?array
{
    foreach (dast_read_all_scans() as $s) {
        if (($s['id'] ?? '') === $id) {
            return $s;
        }
    }
    return null;
}

function dast_delete_scan_by_id(string $id): bool
{
    $scans = dast_read_all_scans();
    $next = [];
    $found = false;
    foreach ($scans as $s) {
        if (($s['id'] ?? '') === $id) {
            $found = true;
            continue;
        }
        $next[] = $s;
    }
    if ($found) {
        dast_write_all_scans($next);
    }
    return $found;
}

/**
 * Simple IP-based rate limiter: max 25 scans per 15 minutes per client IP.
 */
function dast_check_rate_limit(int $maxRequests = 25, int $windowSec = 900): ?int
{
    dast_ensure_data_dir();
    $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $now = time();

    $buckets = [];
    if (file_exists(DAST_RATE_FILE)) {
        $raw = @file_get_contents(DAST_RATE_FILE);
        $decoded = $raw ? json_decode($raw, true) : null;
        if (is_array($decoded)) {
            $buckets = $decoded;
        }
    }

    // Prune expired buckets
    foreach ($buckets as $key => $entry) {
        if (($entry['resetAt'] ?? 0) < $now) {
            unset($buckets[$key]);
        }
    }

    $current = $buckets[$ip] ?? ['count' => 0, 'resetAt' => $now + $windowSec];
    if ($current['count'] >= $maxRequests) {
        return max(1, (int)($current['resetAt'] - $now));
    }

    $current['count']++;
    $buckets[$ip] = $current;
    @file_put_contents(DAST_RATE_FILE, json_encode($buckets), LOCK_EX);
    return null;
}
