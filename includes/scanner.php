<?php
/**
 * DAST Shield — Defensive Non-Destructive Security Scanner Engine (PHP)
 * Audits: HTTP Security Headers, TLS/SSL Certificates, Cookies, CORS/Disclosure,
 * Passive HTML Posture, and OWASP Top 10 (2021) Weighted Scoring.
 */

require_once __DIR__ . '/url_validator.php';
require_once __DIR__ . '/http_client.php';
require_once __DIR__ . '/autofix.php';
if (file_exists(__DIR__ . '/crawler.php')) {
    require_once __DIR__ . '/crawler.php';
}
if (file_exists(__DIR__ . '/tech_detector.php')) {
    require_once __DIR__ . '/tech_detector.php';
}

/**
 * 1. HTTP Security Headers Audit (OWASP Secure Headers Project)
 */
function dast_analyze_headers(array $headers, string $finalUrl): array
{
    $findings = [];
    $passed = [];
    $isHttps = stripos($finalUrl, 'https://') === 0;

    // HSTS
    $hsts = $headers['strict-transport-security'] ?? '';
    if ($hsts === '') {
        $findings[] = [
            'id' => 'HDR-HSTS-MISSING',
            'title' => 'Missing Strict-Transport-Security (HSTS) Header',
            'severity' => $isHttps ? 'High' : 'Medium',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'The application does not enforce HTTPS connections via HSTS, leaving users vulnerable to protocol downgrade and SSL-stripping attacks.',
            'evidence' => 'Header "Strict-Transport-Security" was not present in the HTTP response.',
            'remediation' => 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
        ];
    } else {
        $maxAge = 0;
        if (preg_match('/max-age=(\d+)/i', $hsts, $m)) {
            $maxAge = (int)$m[1];
        }
        if ($maxAge < 15552000) {
            $findings[] = [
                'id' => 'HDR-HSTS-WEAK',
                'title' => 'Weak HSTS max-age Duration',
                'severity' => 'Low',
                'category' => 'HTTP Security Headers',
                'owasp' => 'A05:2021 - Security Misconfiguration',
                'description' => "HSTS max-age is set to {$maxAge} seconds, shorter than the recommended 6–12 months.",
                'evidence' => 'Strict-Transport-Security: ' . $hsts,
                'remediation' => 'Increase max-age to at least 31536000 (1 year) and include includeSubDomains.',
            ];
        } else {
            $passed[] = [
                'id' => 'HDR-HSTS-PASS',
                'title' => 'Strict-Transport-Security (HSTS) Properly Configured',
                'category' => 'HTTP Security Headers',
                'evidence' => 'Strict-Transport-Security: ' . $hsts,
            ];
        }
    }

    // Content-Security-Policy (CSP)
    $csp = $headers['content-security-policy'] ?? '';
    if ($csp === '') {
        $findings[] = [
            'id' => 'HDR-CSP-MISSING',
            'title' => 'Missing Content-Security-Policy (CSP) Header',
            'severity' => 'High',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'Without a Content-Security-Policy header, browsers cannot restrict which scripts or resources are allowed to execute, increasing XSS exposure.',
            'evidence' => 'Header "Content-Security-Policy" was not present in the HTTP response.',
            'remediation' => "Define a strict CSP, e.g.: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self';",
        ];
    } else {
        $unsafeFlags = [];
        if (stripos($csp, "'unsafe-inline'") !== false && stripos($csp, "script-src 'self'") === false) {
            $unsafeFlags[] = "'unsafe-inline'";
        }
        if (stripos($csp, "'unsafe-eval'") !== false) {
            $unsafeFlags[] = "'unsafe-eval'";
        }

        if (!empty($unsafeFlags)) {
            $findings[] = [
                'id' => 'HDR-CSP-UNSAFE',
                'title' => 'Content-Security-Policy Contains Unsafe Directives',
                'severity' => 'Medium',
                'category' => 'HTTP Security Headers',
                'owasp' => 'A05:2021 - Security Misconfiguration',
                'description' => 'The CSP header allows ' . implode(' and ', $unsafeFlags) . ', weakening XSS mitigation.',
                'evidence' => 'Content-Security-Policy: ' . substr($csp, 0, 220),
                'remediation' => 'Replace unsafe-inline / unsafe-eval with cryptographic nonces or SHA-256 hashes.',
            ];
        } else {
            $passed[] = [
                'id' => 'HDR-CSP-PASS',
                'title' => 'Content-Security-Policy (CSP) Present & Hardened',
                'category' => 'HTTP Security Headers',
                'evidence' => 'Content-Security-Policy: ' . substr($csp, 0, 140),
            ];
        }
    }

    // X-Frame-Options / frame-ancestors
    $xfo = $headers['x-frame-options'] ?? '';
    $hasFrameAncestors = $csp !== '' && stripos($csp, 'frame-ancestors') !== false;
    if ($xfo === '' && !$hasFrameAncestors) {
        $findings[] = [
            'id' => 'HDR-XFO-MISSING',
            'title' => 'Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)',
            'severity' => 'Medium',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'The page can potentially be embedded inside an external <iframe>, exposing users to Clickjacking attacks.',
            'evidence' => 'Neither "X-Frame-Options" nor CSP "frame-ancestors" directive was detected.',
            'remediation' => "Add header: X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'self'.",
        ];
    } else {
        $passed[] = [
            'id' => 'HDR-XFO-PASS',
            'title' => 'Clickjacking Protection Enabled',
            'category' => 'HTTP Security Headers',
            'evidence' => $xfo !== '' ? 'X-Frame-Options: ' . $xfo : 'Protected via CSP frame-ancestors',
        ];
    }

    // X-Content-Type-Options
    $xcto = $headers['x-content-type-options'] ?? '';
    if (strtolower(trim($xcto)) !== 'nosniff') {
        $findings[] = [
            'id' => 'HDR-XCTO-MISSING',
            'title' => 'Missing or Misconfigured X-Content-Type-Options Header',
            'severity' => 'Medium',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'Browsers may MIME-sniff responses away from the declared Content-Type, risking unintended script execution.',
            'evidence' => $xcto !== '' ? 'X-Content-Type-Options: ' . $xcto : 'Header "X-Content-Type-Options" is missing.',
            'remediation' => 'Add header: X-Content-Type-Options: nosniff',
        ];
    } else {
        $passed[] = [
            'id' => 'HDR-XCTO-PASS',
            'title' => 'X-Content-Type-Options Set to nosniff',
            'category' => 'HTTP Security Headers',
            'evidence' => 'X-Content-Type-Options: ' . $xcto,
        ];
    }

    // Referrer-Policy
    $refPolicy = $headers['referrer-policy'] ?? '';
    if ($refPolicy === '') {
        $findings[] = [
            'id' => 'HDR-REFERRER-MISSING',
            'title' => 'Missing Referrer-Policy Header',
            'severity' => 'Low',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'Without Referrer-Policy, sensitive URL paths or query strings may leak to third-party sites.',
            'evidence' => 'Header "Referrer-Policy" was not present.',
            'remediation' => 'Add header: Referrer-Policy: strict-origin-when-cross-origin',
        ];
    } else {
        $passed[] = [
            'id' => 'HDR-REFERRER-PASS',
            'title' => 'Referrer-Policy Configured',
            'category' => 'HTTP Security Headers',
            'evidence' => 'Referrer-Policy: ' . $refPolicy,
        ];
    }

    // Permissions-Policy
    $permPolicy = $headers['permissions-policy'] ?? '';
    if ($permPolicy === '') {
        $findings[] = [
            'id' => 'HDR-PERMISSIONS-MISSING',
            'title' => 'Missing Permissions-Policy Header',
            'severity' => 'Low',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'Permissions-Policy restricts access to sensitive browser APIs (camera, microphone, geolocation).',
            'evidence' => 'Header "Permissions-Policy" was not present.',
            'remediation' => 'Add header: Permissions-Policy: geolocation=(), microphone=(), camera=()',
        ];
    } else {
        $passed[] = [
            'id' => 'HDR-PERMISSIONS-PASS',
            'title' => 'Permissions-Policy Configured',
            'category' => 'HTTP Security Headers',
            'evidence' => 'Permissions-Policy: ' . substr($permPolicy, 0, 120),
        ];
    }

    // Cross-Origin-Opener-Policy
    $coop = $headers['cross-origin-opener-policy'] ?? '';
    if ($coop === '') {
        $findings[] = [
            'id' => 'HDR-COOP-MISSING',
            'title' => 'Missing Cross-Origin-Opener-Policy (COOP) Header',
            'severity' => 'Info',
            'category' => 'HTTP Security Headers',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'COOP isolates the browsing context group, helping mitigate cross-origin side-channel attacks.',
            'evidence' => 'Header "Cross-Origin-Opener-Policy" was not present.',
            'remediation' => 'Add header: Cross-Origin-Opener-Policy: same-origin',
        ];
    } else {
        $passed[] = [
            'id' => 'HDR-COOP-PASS',
            'title' => 'Cross-Origin-Opener-Policy (COOP) Configured',
            'category' => 'HTTP Security Headers',
            'evidence' => 'Cross-Origin-Opener-Policy: ' . $coop,
        ];
    }

    return ['findings' => $findings, 'passed' => $passed];
}

/**
 * 2. SSL/TLS & Transport Security Audit
 */
function dast_analyze_tls(string $finalUrl): array
{
    $findings = [];
    $passed = [];
    $isHttps = stripos($finalUrl, 'https://') === 0;
    $tlsInfo = [
        'httpsEnabled' => $isHttps,
        'protocol' => null,
        'issuer' => null,
        'validFrom' => null,
        'validTo' => null,
        'daysRemaining' => null,
        'authorized' => null,
    ];

    if (!$isHttps) {
        $findings[] = [
            'id' => 'TLS-NO-HTTPS',
            'title' => 'Application Served Over Unencrypted HTTP',
            'severity' => 'Critical',
            'category' => 'Transport Security (TLS/HTTPS)',
            'owasp' => 'A02:2021 - Cryptographic Failures',
            'description' => 'The target is served over plain HTTP. Credentials and session data can be intercepted in transit.',
            'evidence' => 'Final URL: ' . $finalUrl,
            'remediation' => 'Enable HTTPS with a valid SSL/TLS certificate and redirect all HTTP traffic to HTTPS.',
        ];
        return ['findings' => $findings, 'passed' => $passed, 'tlsInfo' => $tlsInfo];
    }

    $passed[] = [
        'id' => 'TLS-HTTPS-ENABLED',
        'title' => 'HTTPS Transport Enabled',
        'category' => 'Transport Security (TLS/HTTPS)',
        'evidence' => 'Final URL uses HTTPS: ' . $finalUrl,
    ];

    $parts = parse_url($finalUrl);
    $host = $parts['host'] ?? '';
    $port = isset($parts['port']) ? (int)$parts['port'] : 443;

    // Inspect TLS certificate via OpenSSL stream socket
    $verifyCtx = stream_context_create([
        'ssl' => [
            'capture_peer_cert' => true,
            'verify_peer' => true,
            'verify_peer_name' => true,
            'SNI_enabled' => true,
            'peer_name' => $host,
        ],
    ]);

    $errno = 0;
    $errstr = '';
    $socket = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $verifyCtx);
    $trusted = true;

    if (!$socket) {
        $trusted = false;
        $fallbackCtx = stream_context_create([
            'ssl' => [
                'capture_peer_cert' => true,
                'verify_peer' => false,
                'verify_peer_name' => false,
                'SNI_enabled' => true,
                'peer_name' => $host,
            ],
        ]);
        $socket = @stream_socket_client("ssl://{$host}:{$port}", $errno, $errstr, 8, STREAM_CLIENT_CONNECT, $fallbackCtx);
    }

    if ($socket) {
        $meta = stream_get_meta_data($socket);
        $crypto = $meta['crypto'] ?? [];
        $tlsInfo['protocol'] = $crypto['protocol'] ?? 'TLS';
        $tlsInfo['authorized'] = $trusted;

        $params = stream_context_get_params($socket);
        fclose($socket);

        if (!$trusted) {
            $findings[] = [
                'id' => 'TLS-CERT-UNTRUSTED',
                'title' => 'Untrusted or Invalid SSL/TLS Certificate',
                'severity' => 'Critical',
                'category' => 'Transport Security (TLS/HTTPS)',
                'owasp' => 'A02:2021 - Cryptographic Failures',
                'description' => 'The SSL/TLS certificate failed standard CA trust verification.',
                'evidence' => $errstr !== '' ? $errstr : 'Certificate chain could not be verified.',
                'remediation' => 'Install a valid certificate issued by a trusted CA with full intermediate chain.',
            ];
        } else {
            $passed[] = [
                'id' => 'TLS-CERT-TRUSTED',
                'title' => 'Valid & Trusted SSL/TLS Certificate',
                'category' => 'Transport Security (TLS/HTTPS)',
                'evidence' => 'Certificate passed CA trust validation (' . ($tlsInfo['protocol'] ?? 'TLS') . ').',
            ];
        }

        if (!empty($params['options']['ssl']['peer_certificate'])) {
            $certData = @openssl_x509_parse($params['options']['ssl']['peer_certificate']);
            if (is_array($certData)) {
                $tlsInfo['issuer'] = $certData['issuer']['O'] ?? ($certData['issuer']['CN'] ?? 'Unknown');
                if (!empty($certData['validFrom_time_t'])) {
                    $tlsInfo['validFrom'] = gmdate('Y-m-d', (int)$certData['validFrom_time_t']);
                }
                if (!empty($certData['validTo_time_t'])) {
                    $validToTs = (int)$certData['validTo_time_t'];
                    $tlsInfo['validTo'] = gmdate('Y-m-d', $validToTs);
                    $daysRemaining = (int)floor(($validToTs - time()) / 86400);
                    $tlsInfo['daysRemaining'] = $daysRemaining;

                    if ($daysRemaining < 0) {
                        $findings[] = [
                            'id' => 'TLS-CERT-EXPIRED',
                            'title' => 'SSL/TLS Certificate Has Expired',
                            'severity' => 'Critical',
                            'category' => 'Transport Security (TLS/HTTPS)',
                            'owasp' => 'A02:2021 - Cryptographic Failures',
                            'description' => 'The SSL/TLS certificate expired ' . abs($daysRemaining) . ' days ago.',
                            'evidence' => 'Valid To: ' . $tlsInfo['validTo'],
                            'remediation' => 'Renew the SSL/TLS certificate immediately.',
                        ];
                    } elseif ($daysRemaining <= 21) {
                        $findings[] = [
                            'id' => 'TLS-CERT-EXPIRING-SOON',
                            'title' => 'SSL/TLS Certificate Expiring Soon',
                            'severity' => 'Medium',
                            'category' => 'Transport Security (TLS/HTTPS)',
                            'owasp' => 'A02:2021 - Cryptographic Failures',
                            'description' => "The SSL/TLS certificate expires in {$daysRemaining} days.",
                            'evidence' => 'Valid To: ' . $tlsInfo['validTo'],
                            'remediation' => 'Renew the certificate before expiration.',
                        ];
                    }
                }
            }
        }
    }

    // Check HTTP -> HTTPS redirect
    if ($port === 443) {
        try {
            $httpUrl = 'http://' . $host . ($parts['path'] ?? '/');
            $httpRes = dast_fetch_once($httpUrl, 5);
            $loc = $httpRes['headers']['location'] ?? '';
            if ($httpRes['statusCode'] >= 300 && $httpRes['statusCode'] < 400 && stripos($loc, 'https://') === 0) {
                $passed[] = [
                    'id' => 'TLS-HTTP-REDIRECT',
                    'title' => 'HTTP Automatically Redirects to HTTPS',
                    'category' => 'Transport Security (TLS/HTTPS)',
                    'evidence' => 'HTTP ' . $httpRes['statusCode'] . ' -> ' . $loc,
                ];
            } elseif ($httpRes['statusCode'] >= 200 && $httpRes['statusCode'] < 300) {
                $findings[] = [
                    'id' => 'TLS-NO-HTTP-REDIRECT',
                    'title' => 'HTTP Version Does Not Redirect to HTTPS',
                    'severity' => 'Medium',
                    'category' => 'Transport Security (TLS/HTTPS)',
                    'owasp' => 'A02:2021 - Cryptographic Failures',
                    'description' => 'Accessing the site over plain HTTP served content instead of redirecting to HTTPS.',
                    'evidence' => 'GET ' . $httpUrl . ' returned HTTP ' . $httpRes['statusCode'],
                    'remediation' => 'Configure a permanent 301 redirect from HTTP to HTTPS.',
                ];
            }
        } catch (Exception $e) {
            // Port 80 unreachable is safe
        }
    }

    return ['findings' => $findings, 'passed' => $passed, 'tlsInfo' => $tlsInfo];
}

/**
 * 3. Cookie & Session Security Audit
 */
function dast_analyze_cookies(array $setCookies, string $finalUrl): array
{
    $findings = [];
    $passed = [];
    $isHttps = stripos($finalUrl, 'https://') === 0;

    if (empty($setCookies)) {
        $passed[] = [
            'id' => 'COOKIE-NONE-SET',
            'title' => 'No Unauthenticated Session Cookies Exposed on Landing Page',
            'category' => 'Cookie & Session Security',
            'evidence' => 'No Set-Cookie headers returned on initial request.',
        ];
        return ['findings' => $findings, 'passed' => $passed, 'cookiesAnalyzed' => 0];
    }

    foreach ($setCookies as $idx => $cookieStr) {
        $parts = array_map('trim', explode(';', $cookieStr));
        $namePair = explode('=', $parts[0] ?? ('cookie_' . ($idx + 1)), 2);
        $cookieName = $namePair[0] !== '' ? $namePair[0] : 'cookie_' . ($idx + 1);
        $attrs = array_map('strtolower', array_slice($parts, 1));

        $hasHttpOnly = in_array('httponly', $attrs, true);
        $hasSecure = in_array('secure', $attrs, true);
        $sameSite = '';
        foreach ($attrs as $a) {
            if (strpos($a, 'samesite=') === 0) {
                $sameSite = $a;
                break;
            }
        }

        $missing = [];
        if (!$hasHttpOnly) $missing[] = 'HttpOnly';
        if (!$hasSecure) $missing[] = 'Secure';
        if ($sameSite === '') $missing[] = 'SameSite';

        if (!empty($missing)) {
            $severity = (!$hasHttpOnly || (!$hasSecure && $isHttps)) ? 'Medium' : 'Low';
            $findings[] = [
                'id' => 'COOKIE-FLAGS-' . ($idx + 1),
                'title' => 'Cookie "' . $cookieName . '" Missing Security Attributes (' . implode(', ', $missing) . ')',
                'severity' => $severity,
                'category' => 'Cookie & Session Security',
                'owasp' => 'A07:2021 - Identification and Authentication Failures',
                'description' => 'Missing HttpOnly exposes cookies to JavaScript/XSS theft; missing Secure permits HTTP transmission; missing SameSite increases CSRF risk.',
                'evidence' => 'Set-Cookie: ' . $cookieName . '=***; ' . (implode('; ', array_slice($parts, 1)) ?: '(no attributes)'),
                'remediation' => 'Add HttpOnly; Secure; SameSite=Lax (or Strict) attributes to cookie "' . $cookieName . '".',
            ];
        } else {
            $passed[] = [
                'id' => 'COOKIE-PASS-' . ($idx + 1),
                'title' => 'Cookie "' . $cookieName . '" Properly Hardened',
                'category' => 'Cookie & Session Security',
                'evidence' => 'Attributes verified: HttpOnly, Secure, ' . $sameSite,
            ];
        }
    }

    return ['findings' => $findings, 'passed' => $passed, 'cookiesAnalyzed' => count($setCookies)];
}

/**
 * 4. Information Disclosure, CORS, security.txt & robots.txt Audit
 */
function dast_analyze_disclosure_cors(array $headers, string $finalUrl): array
{
    $findings = [];
    $passed = [];

    $checkKeys = ['server', 'x-powered-by', 'x-aspnet-version', 'x-generator'];
    $exposed = [];
    foreach ($checkKeys as $k) {
        if (!empty($headers[$k])) {
            $val = $headers[$k];
            if ($k !== 'server' || preg_match('/\d+\.\d+|php|apache\/|nginx\/|express/i', $val)) {
                $exposed[] = $k . ': ' . $val;
            }
        }
    }

    if (!empty($exposed)) {
        $findings[] = [
            'id' => 'INFO-SERVER-BANNER',
            'title' => 'Server / Technology Version Disclosure via HTTP Headers',
            'severity' => 'Low',
            'category' => 'Information Disclosure & CORS',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'Backend technology or version details are disclosed in HTTP response headers, assisting attackers in fingerprinting known CVEs.',
            'evidence' => implode(' | ', $exposed),
            'remediation' => 'Disable version banners (e.g., expose_php = Off in php.ini, ServerTokens Prod in Apache, server_tokens off in Nginx).',
        ];
    } else {
        $passed[] = [
            'id' => 'INFO-SERVER-BANNER-PASS',
            'title' => 'No Detailed Technology Versions Disclosed in Headers',
            'category' => 'Information Disclosure & CORS',
            'evidence' => 'No X-Powered-By or detailed Server version strings detected.',
        ];
    }

    // CORS
    $acao = $headers['access-control-allow-origin'] ?? '';
    $acac = strtolower($headers['access-control-allow-credentials'] ?? '');
    if ($acao === '*' && $acac === 'true') {
        $findings[] = [
            'id' => 'CORS-WILDCARD-CREDS',
            'title' => 'Dangerous CORS Configuration (Wildcard Origin with Credentials)',
            'severity' => 'High',
            'category' => 'Information Disclosure & CORS',
            'owasp' => 'A01:2021 - Broken Access Control',
            'description' => 'Combining Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true is an insecure CORS pattern.',
            'evidence' => "Access-Control-Allow-Origin: {$acao}, Access-Control-Allow-Credentials: {$acac}",
            'remediation' => 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
        ];
    } elseif ($acao === '*') {
        $findings[] = [
            'id' => 'CORS-WILDCARD',
            'title' => 'Overly Permissive CORS Policy (Access-Control-Allow-Origin: *)',
            'severity' => 'Info',
            'category' => 'Information Disclosure & CORS',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => 'The endpoint allows any origin to read responses via CORS. Ensure no sensitive user data is exposed.',
            'evidence' => 'Access-Control-Allow-Origin: *',
            'remediation' => 'Restrict CORS to trusted origins unless this is intentionally a public API.',
        ];
    } else {
        $passed[] = [
            'id' => 'CORS-PASS',
            'title' => 'No Overly Permissive Wildcard CORS Policy Detected',
            'category' => 'Information Disclosure & CORS',
            'evidence' => $acao !== '' ? 'Access-Control-Allow-Origin: ' . $acao : 'Default same-origin policy in effect.',
        ];
    }

    // Origin probes: /.well-known/security.txt & /robots.txt
    $parts = parse_url($finalUrl);
    $origin = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? '') . (isset($parts['port']) ? ':' . $parts['port'] : '');

    try {
        $secRes = dast_fetch_once($origin . '/.well-known/security.txt', 4);
        if ($secRes['statusCode'] === 200 && stripos($secRes['body'], 'contact:') !== false) {
            $passed[] = [
                'id' => 'META-SECURITY-TXT-PASS',
                'title' => 'RFC 9116 security.txt Policy Found',
                'category' => 'Information Disclosure & CORS',
                'evidence' => $origin . '/.well-known/security.txt is present.',
            ];
        } else {
            $findings[] = [
                'id' => 'META-SECURITY-TXT-MISSING',
                'title' => 'Missing /.well-known/security.txt Disclosure Policy',
                'severity' => 'Info',
                'category' => 'Information Disclosure & CORS',
                'owasp' => 'A05:2021 - Security Misconfiguration',
                'description' => 'Publishing a security.txt file (RFC 9116) provides security researchers a clear responsible disclosure channel.',
                'evidence' => 'GET ' . $origin . '/.well-known/security.txt returned HTTP ' . $secRes['statusCode'],
                'remediation' => 'Create /.well-known/security.txt with Contact and Expires fields.',
            ];
        }
    } catch (Exception $e) {
        // Ignore transient probe failure
    }

    try {
        $robRes = dast_fetch_once($origin . '/robots.txt', 4);
        if ($robRes['statusCode'] === 200 && preg_match_all('/disallow:\s*\/?(admin|backup|config|db|debug|internal|private|secret|staging)/i', $robRes['body'], $m)) {
            $findings[] = [
                'id' => 'INFO-ROBOTS-SENSITIVE',
                'title' => 'robots.txt Lists Potentially Sensitive Paths',
                'severity' => 'Info',
                'category' => 'Information Disclosure & CORS',
                'owasp' => 'A01:2021 - Broken Access Control',
                'description' => 'robots.txt is publicly readable and lists paths that appear administrative or internal. Do not rely on robots.txt for access control.',
                'evidence' => implode(', ', array_slice($m[0], 0, 5)),
                'remediation' => 'Enforce authentication and authorization on all sensitive endpoints.',
            ];
        }
    } catch (Exception $e) {
        // Ignore transient probe failure
    }

    return ['findings' => $findings, 'passed' => $passed];
}

/**
 * 5. Passive HTML Security Posture Audit
 */
function dast_analyze_html(string $html, string $finalUrl, string $contentType): array
{
    $findings = [];
    $passed = [];
    $meta = [
        'title' => null,
        'formsCount' => 0,
        'externalScriptsCount' => 0,
    ];

    if ($html === '' || ($contentType !== '' && stripos($contentType, 'html') === false)) {
        return ['findings' => $findings, 'passed' => $passed, 'meta' => $meta];
    }

    $isHttps = stripos($finalUrl, 'https://') === 0;
    $targetHost = strtolower(parse_url($finalUrl, PHP_URL_HOST) ?? '');

    if (preg_match('/<title[^>]*>([\s\S]*?)<\/title>/i', $html, $tm)) {
        $meta['title'] = substr(trim(preg_replace('/\s+/', ' ', $tm[1])), 0, 120);
    }

    // Mixed content
    if ($isHttps) {
        if (preg_match_all('/<(?:script|link|img|iframe)\b[^>]*(?:src|href)=["\'](http:\/\/[^"\']+)["\']/i', $html, $mm)) {
            $findings[] = [
                'id' => 'HTML-MIXED-CONTENT',
                'title' => 'Mixed Content Detected (Insecure HTTP Resources on HTTPS Page)',
                'severity' => 'Medium',
                'category' => 'HTML & Client-Side Posture',
                'owasp' => 'A02:2021 - Cryptographic Failures',
                'description' => 'The HTTPS page references resources over plain HTTP, risking blocking or tampering in transit.',
                'evidence' => implode(' | ', array_slice($mm[1], 0, 5)),
                'remediation' => 'Update all resource URLs to use HTTPS.',
            ];
        } else {
            $passed[] = [
                'id' => 'HTML-MIXED-CONTENT-PASS',
                'title' => 'No Mixed HTTP Content Detected',
                'category' => 'HTML & Client-Side Posture',
                'evidence' => 'All inspected resource references use HTTPS or relative paths.',
            ];
        }
    }

    // External scripts missing SRI
    $missingSri = [];
    if (preg_match_all('/<script\b([^>]*)>/i', $html, $sm)) {
        foreach ($sm[1] as $attrs) {
            if (preg_match('/\bsrc=["\'](https?:\/\/[^"\']+)["\']/i', $attrs, $srcM)) {
                $srcHost = strtolower(parse_url($srcM[1], PHP_URL_HOST) ?? '');
                if ($srcHost !== '' && $srcHost !== $targetHost) {
                    $meta['externalScriptsCount']++;
                    if (!preg_match('/\bintegrity=["\'][^"\']+["\']/i', $attrs)) {
                        if (count($missingSri) < 5) {
                            $missingSri[] = $srcM[1];
                        }
                    }
                }
            }
        }
    }

    if (!empty($missingSri)) {
        $findings[] = [
            'id' => 'HTML-MISSING-SRI',
            'title' => 'Third-Party Scripts Missing Subresource Integrity (SRI)',
            'severity' => 'Low',
            'category' => 'HTML & Client-Side Posture',
            'owasp' => 'A08:2021 - Software and Data Integrity Failures',
            'description' => 'External JavaScript files are loaded without an integrity hash attribute.',
            'evidence' => implode(' | ', $missingSri),
            'remediation' => 'Add integrity="sha384-..." and crossorigin="anonymous" to third-party <script> tags.',
        ];
    } elseif ($meta['externalScriptsCount'] > 0) {
        $passed[] = [
            'id' => 'HTML-SRI-PASS',
            'title' => 'All Third-Party Scripts Use Subresource Integrity (SRI)',
            'category' => 'HTML & Client-Side Posture',
            'evidence' => $meta['externalScriptsCount'] . ' external script(s) verified.',
        ];
    }

    // Insecure HTTP form actions
    $insecureForms = [];
    if (preg_match_all('/<form\b([^>]*)>/i', $html, $fm)) {
        $meta['formsCount'] = count($fm[1]);
        foreach ($fm[1] as $attrs) {
            if (preg_match('/\baction=["\'](http:\/\/[^"\']+)["\']/i', $attrs, $actM)) {
                if (count($insecureForms) < 5) {
                    $insecureForms[] = $actM[1];
                }
            }
        }
    }

    if (!empty($insecureForms)) {
        $findings[] = [
            'id' => 'HTML-INSECURE-FORM',
            'title' => 'HTML Form Submits Data Over Unencrypted HTTP',
            'severity' => 'High',
            'category' => 'HTML & Client-Side Posture',
            'owasp' => 'A02:2021 - Cryptographic Failures',
            'description' => 'One or more HTML forms submit data to an unencrypted http:// endpoint.',
            'evidence' => implode(' | ', $insecureForms),
            'remediation' => 'Change form action URLs to HTTPS or relative paths served over HTTPS.',
        ];
    } elseif ($meta['formsCount'] > 0) {
        $passed[] = [
            'id' => 'HTML-FORMS-HTTPS-PASS',
            'title' => 'All Detected HTML Forms Use Secure Submission Targets',
            'category' => 'HTML & Client-Side Posture',
            'evidence' => $meta['formsCount'] . ' form(s) inspected; none submit over plain HTTP.',
        ];
    }

    // Reverse tabnabbing (target="_blank" without rel="noopener")
    $unsafeBlank = 0;
    if (preg_match_all('/<a\b([^>]*target=["\']_blank["\'][^>]*)>/i', $html, $am)) {
        foreach ($am[1] as $attrs) {
            if (!preg_match('/\brel=["\'][^"\']*(?:noopener|noreferrer)[^"\']*["\']/i', $attrs)) {
                $unsafeBlank++;
            }
        }
    }

    if ($unsafeBlank > 0) {
        $findings[] = [
            'id' => 'HTML-TARGET-BLANK',
            'title' => 'External Links Using target="_blank" Without rel="noopener"',
            'severity' => 'Info',
            'category' => 'HTML & Client-Side Posture',
            'owasp' => 'A05:2021 - Security Misconfiguration',
            'description' => "Found {$unsafeBlank} link(s) opening in a new tab without rel=\"noopener noreferrer\".",
            'evidence' => "{$unsafeBlank} anchor tag(s) missing rel=\"noopener\"",
            'remediation' => 'Add rel="noopener noreferrer" to all links using target="_blank".',
        ];
    }

    return ['findings' => $findings, 'passed' => $passed, 'meta' => $meta];
}

/**
 * 6. Scoring & OWASP Top 10 Summary Engine
 */
function dast_calculate_score(array $findings, array $passed): array
{
    $weights = ['Critical' => 25, 'High' => 15, 'Medium' => 8, 'Low' => 3, 'Info' => 0];
    $order = ['Critical' => 1, 'High' => 2, 'Medium' => 3, 'Low' => 4, 'Info' => 5];

    $counts = [
        'Critical' => 0,
        'High' => 0,
        'Medium' => 0,
        'Low' => 0,
        'Info' => 0,
        'Passed' => count($passed),
    ];

    $penalty = 0;
    $owaspMap = [];

    foreach ($findings as $f) {
        $sev = $f['severity'] ?? 'Info';
        if (isset($counts[$sev])) {
            $counts[$sev]++;
        }
        $penalty += $weights[$sev] ?? 0;

        if (!empty($f['owasp'])) {
            $owaspMap[$f['owasp']] = ($owaspMap[$f['owasp']] ?? 0) + 1;
        }
    }

    $score = max(0, min(100, 100 - $penalty));

    $grade = 'F';
    if ($score >= 95 && $counts['Critical'] === 0 && $counts['High'] === 0) $grade = 'A+';
    elseif ($score >= 85 && $counts['Critical'] === 0) $grade = 'A';
    elseif ($score >= 70 && $counts['Critical'] === 0) $grade = 'B';
    elseif ($score >= 55) $grade = 'C';
    elseif ($score >= 40) $grade = 'D';

    $riskLevel = 'Low';
    if ($counts['Critical'] > 0 || $score < 45) $riskLevel = 'Critical';
    elseif ($counts['High'] > 0 || $score < 65) $riskLevel = 'High';
    elseif ($counts['Medium'] > 0 || $score < 85) $riskLevel = 'Medium';

    usort($findings, function ($a, $b) use ($order) {
        return ($order[$a['severity']] ?? 99) <=> ($order[$b['severity']] ?? 99);
    });

    arsort($owaspMap);
    $owaspBreakdown = [];
    foreach ($owaspMap as $cat => $cnt) {
        $owaspBreakdown[] = ['category' => $cat, 'count' => $cnt];
    }

    return [
        'score' => $score,
        'grade' => $grade,
        'riskLevel' => $riskLevel,
        'counts' => $counts,
        'owaspBreakdown' => $owaspBreakdown,
        'sortedFindings' => $findings,
    ];
}

/**
 * Tags findings with the exact page URL where they were discovered.
 */
function dast_tag_page_url(array $findings, string $pageUrl): array
{
    foreach ($findings as &$f) {
        if (empty($f['pageUrl'])) {
            $f['pageUrl'] = $pageUrl;
        }
    }
    unset($f);
    return $findings;
}

/**
 * Main Scan Orchestrator (Supports Full Multi-Page Website Crawl + Outdated Component Audit)
 */
function dast_run_security_scan(string $rawUrl, bool $crawlSite = true, int $maxPages = 8): array
{
    $startTime = microtime(true);
    $scanId = bin2hex(random_bytes(6));
    $maxPages = max(1, min(10, $maxPages));

    $validated = dast_validate_target_url($rawUrl);
    $response = dast_safe_fetch($validated['url'], 12);
    $finalUrl = $response['finalUrl'];

    // 1. Primary Page Full Audit
    $headersAudit = dast_analyze_headers($response['headers'], $finalUrl);
    $tlsAudit = dast_analyze_tls($finalUrl);
    $cookiesAudit = dast_analyze_cookies($response['setCookies'], $finalUrl);
    $disclosureAudit = dast_analyze_disclosure_cors($response['headers'], $finalUrl);
    $htmlAudit = dast_analyze_html($response['body'], $finalUrl, $response['headers']['content-type'] ?? '');
    $techAudit = function_exists('dast_detect_outdated_components')
        ? dast_detect_outdated_components($response['body'], $finalUrl)
        : ['findings' => [], 'detected' => [], 'upgrades' => []];

    $primaryFindings = array_merge(
        dast_tag_page_url($tlsAudit['findings'], $finalUrl),
        dast_tag_page_url($headersAudit['findings'], $finalUrl),
        dast_tag_page_url($cookiesAudit['findings'], $finalUrl),
        dast_tag_page_url($disclosureAudit['findings'], $finalUrl),
        dast_tag_page_url($htmlAudit['findings'], $finalUrl),
        $techAudit['findings']
    );

    $allFindings = $primaryFindings;
    $allPassed = array_merge(
        $tlsAudit['passed'],
        $headersAudit['passed'],
        $cookiesAudit['passed'],
        $disclosureAudit['passed'],
        $htmlAudit['passed']
    );

    $allUpgrades = $techAudit['upgrades'];
    $allDetectedLibs = $techAudit['detected'];
    $crawledPages = [
        [
            'url' => $finalUrl,
            'statusCode' => $response['statusCode'],
            'title' => $htmlAudit['meta']['title'] ?: '(No Title)',
            'issuesCount' => count($primaryFindings),
            'outdatedLibs' => count(array_filter($techAudit['detected'], fn($d) => !empty($d['outdated']))),
        ],
    ];

    // 2. Multi-Page Same-Origin Crawl (if enabled, with 15-second total budget to prevent Hostinger timeouts)
    if ($crawlSite && function_exists('dast_extract_internal_links') && stripos($response['headers']['content-type'] ?? 'text/html', 'html') !== false) {
        $visited = [rtrim($finalUrl, '/') => true];
        $candidateLinks = dast_extract_internal_links($response['body'], $finalUrl, 20);
        $crawlDeadline = microtime(true) + 15.0;

        // Index existing finding IDs on primary page to avoid noisy duplicate site-wide header alerts
        $seenFindingKeys = [];
        foreach ($allFindings as $f) {
            $seenFindingKeys[($f['id'] ?? '') . '|' . ($f['pageUrl'] ?? '')] = true;
            if (strpos($f['id'] ?? '', 'HDR-') === 0) {
                $seenFindingKeys['SITE_HDR|' . $f['id']] = true;
            }
        }

        foreach ($candidateLinks as $linkUrl) {
            if (count($crawledPages) >= $maxPages || microtime(true) > $crawlDeadline) {
                break;
            }
            $normKey = rtrim($linkUrl, '/');
            if (isset($visited[$normKey])) {
                continue;
            }
            $visited[$normKey] = true;

            try {
                $subRes = dast_safe_fetch($linkUrl, 5);
                $subFinalUrl = $subRes['finalUrl'];
                $subCt = $subRes['headers']['content-type'] ?? '';

                $subHeaders = dast_analyze_headers($subRes['headers'], $subFinalUrl);
                $subCookies = dast_analyze_cookies($subRes['setCookies'], $subFinalUrl);
                $subHtml = dast_analyze_html($subRes['body'], $subFinalUrl, $subCt);
                $subTech = function_exists('dast_detect_outdated_components')
                    ? dast_detect_outdated_components($subRes['body'], $subFinalUrl)
                    : ['findings' => [], 'detected' => [], 'upgrades' => []];

                $pageSpecificFindings = array_merge(
                    dast_tag_page_url($subHeaders['findings'], $subFinalUrl),
                    dast_tag_page_url($subCookies['findings'], $subFinalUrl),
                    dast_tag_page_url($subHtml['findings'], $subFinalUrl),
                    $subTech['findings']
                );

                $addedOnPage = 0;
                foreach ($pageSpecificFindings as $pf) {
                    $fid = $pf['id'] ?? '';
                    // Skip header findings that were already reported on the primary page (keep unique page issues!)
                    if (strpos($fid, 'HDR-') === 0 && isset($seenFindingKeys['SITE_HDR|' . $fid])) {
                        continue;
                    }
                    $dedupKey = $fid . '|' . ($pf['pageUrl'] ?? $subFinalUrl);
                    if (!isset($seenFindingKeys[$dedupKey])) {
                        $seenFindingKeys[$dedupKey] = true;
                        $allFindings[] = $pf;
                        $addedOnPage++;
                    }
                }

                foreach ($subTech['upgrades'] as $uk => $uv) {
                    if (!isset($allUpgrades[$uk])) {
                        $allUpgrades[$uk] = $uv;
                    }
                }
                foreach ($subTech['detected'] as $dl) {
                    $allDetectedLibs[] = $dl;
                }

                $crawledPages[] = [
                    'url' => $subFinalUrl,
                    'statusCode' => $subRes['statusCode'],
                    'title' => $subHtml['meta']['title'] ?: '(No Title)',
                    'issuesCount' => count($pageSpecificFindings),
                    'newUniqueIssues' => $addedOnPage,
                    'outdatedLibs' => count(array_filter($subTech['detected'], fn($d) => !empty($d['outdated']))),
                ];
            } catch (Exception $e) {
                // Skip unreachable secondary link safely
            }
        }
    }

    $summary = dast_calculate_score($allFindings, $allPassed);
    $autofix = dast_generate_autofix_pack($summary['sortedFindings'], $allUpgrades);
    $durationMs = (int)round((microtime(true) - $startTime) * 1000);

    $inspectedHeaders = $response['headers'];
    if (!empty($response['setCookies'])) {
        $inspectedHeaders['set-cookie'] = count($response['setCookies']) . ' cookie(s) redacted';
    }

    return [
        'id' => $scanId,
        'scannedAt' => gmdate('c'),
        'durationMs' => $durationMs,
        'crawlEnabled' => $crawlSite,
        'pagesScanned' => count($crawledPages),
        'crawledPages' => $crawledPages,
        'detectedLibraries' => $allDetectedLibs,
        'target' => [
            'inputUrl' => $validated['url'],
            'finalUrl' => $finalUrl,
            'hostname' => parse_url($finalUrl, PHP_URL_HOST) ?? $validated['host'],
            'resolvedIp' => $validated['resolvedIp'],
            'httpStatus' => $response['statusCode'],
            'pageTitle' => $htmlAudit['meta']['title'],
            'redirects' => count($response['redirectChain']),
        ],
        'tls' => $tlsAudit['tlsInfo'],
        'stats' => [
            'score' => $summary['score'],
            'grade' => $summary['grade'],
            'riskLevel' => $summary['riskLevel'],
            'counts' => $summary['counts'],
            'formsCount' => $htmlAudit['meta']['formsCount'],
            'externalScriptsCount' => $htmlAudit['meta']['externalScriptsCount'],
            'cookiesAnalyzed' => $cookiesAudit['cookiesAnalyzed'],
        ],
        'owaspBreakdown' => $summary['owaspBreakdown'],
        'findings' => $summary['sortedFindings'],
        'passed' => $allPassed,
        'autofix' => $autofix,
        'responseHeaders' => $inspectedHeaders,
    ];
}
