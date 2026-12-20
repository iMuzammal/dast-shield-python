<?php
/**
 * Safe Non-Destructive HTTP/HTTPS Client (cURL)
 * Enforces timeouts, body size limits, and SSRF validation on every redirect hop.
 */

require_once __DIR__ . '/url_validator.php';

define('DAST_USER_AGENT', 'DAST-Shield-Security-Auditor/1.0 (Non-Destructive Academic Scanner)');
define('DAST_MAX_BODY_BYTES', 524288); // 512 KB cap
define('DAST_MAX_REDIRECTS', 5);

/**
 * Resolves a relative or absolute redirect Location against a base URL.
 */
function dast_resolve_redirect_url(string $baseUrl, string $location): string
{
    $location = trim($location);
    if (preg_match('/^https?:\/\//i', $location)) {
        return $location;
    }

    $base = parse_url($baseUrl);
    $scheme = $base['scheme'] ?? 'https';
    $host = $base['host'] ?? '';
    $port = isset($base['port']) ? ':' . $base['port'] : '';

    if (substr($location, 0, 2) === '//') {
        return $scheme . ':' . $location;
    }

    if (substr($location, 0, 1) === '/') {
        return $scheme . '://' . $host . $port . $location;
    }

    $basePath = $base['path'] ?? '/';
    $dir = rtrim(dirname($basePath), '/');
    return $scheme . '://' . $host . $port . $dir . '/' . $location;
}

/**
 * Performs a single non-destructive HTTP/HTTPS GET request without auto-redirects.
 *
 * @return array{url:string, statusCode:int, headers:array, setCookies:array, body:string}
 * @throws Exception
 */
function dast_fetch_once(string $targetUrl, int $timeoutSec = 10): array
{
    if (!function_exists('curl_init')) {
        throw new Exception('PHP cURL extension is required on the server.');
    }

    $headers = [];
    $setCookies = [];

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL => $targetUrl,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT => $timeoutSec,
        CURLOPT_CONNECTTIMEOUT => min(6, $timeoutSec),
        CURLOPT_USERAGENT => DAST_USER_AGENT,
        CURLOPT_SSL_VERIFYPEER => false, // TLS trust is audited separately in TLS module
        CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_HTTPHEADER => [
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.9',
        ],
        CURLOPT_HEADERFUNCTION => function ($curl, $headerLine) use (&$headers, &$setCookies) {
            $len = strlen($headerLine);
            $colonPos = strpos($headerLine, ':');
            if ($colonPos !== false) {
                $name = strtolower(trim(substr($headerLine, 0, $colonPos)));
                $value = trim(substr($headerLine, $colonPos + 1));
                if ($name === 'set-cookie') {
                    $setCookies[] = $value;
                } else {
                    if (isset($headers[$name])) {
                        $headers[$name] .= ', ' . $value;
                    } else {
                        $headers[$name] = $value;
                    }
                }
            }
            return $len;
        },
    ]);

    $body = curl_exec($ch);
    if ($body === false) {
        $err = curl_error($ch);
        curl_close($ch);
        throw new Exception('Network request failed: ' . $err);
    }

    $statusCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if (strlen($body) > DAST_MAX_BODY_BYTES) {
        $body = substr($body, 0, DAST_MAX_BODY_BYTES);
    }

    return [
        'url' => $targetUrl,
        'statusCode' => $statusCode,
        'headers' => $headers,
        'setCookies' => $setCookies,
        'body' => $body,
    ];
}

/**
 * Safely follows up to DAST_MAX_REDIRECTS hops while re-validating each hop for SSRF.
 */
function dast_safe_fetch(string $startUrl, int $timeoutSec = 12): array
{
    $redirectChain = [];
    $currentUrl = $startUrl;

    for ($hop = 0; $hop <= DAST_MAX_REDIRECTS; $hop++) {
        $res = dast_fetch_once($currentUrl, $timeoutSec);
        $isRedirect = $res['statusCode'] >= 300
            && $res['statusCode'] < 400
            && !empty($res['headers']['location']);

        if (!$isRedirect || $hop === DAST_MAX_REDIRECTS) {
            $res['finalUrl'] = $currentUrl;
            $res['redirectChain'] = $redirectChain;
            return $res;
        }

        $nextUrl = dast_resolve_redirect_url($currentUrl, $res['headers']['location']);
        dast_validate_target_url($nextUrl);

        $redirectChain[] = [
            'from' => $currentUrl,
            'to' => $nextUrl,
            'statusCode' => $res['statusCode'],
        ];
        $currentUrl = $nextUrl;
    }

    throw new Exception('Too many redirects.');
}
