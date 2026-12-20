<?php
/**
 * URL Validation & SSRF Protection Utility
 * Blocks localhost, private, loopback, link-local, and reserved IP ranges.
 */

function dast_is_public_ip(string $ip): bool
{
    $flags = FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE;
    return filter_var($ip, FILTER_VALIDATE_IP, $flags) !== false;
}

/**
 * Validates and normalizes a target URL, resolving DNS to prevent SSRF.
 *
 * @return array{url:string, host:string, scheme:string, port:int|null, path:string, resolvedIp:string}
 * @throws Exception
 */
function dast_validate_target_url(string $rawUrl): array
{
    $candidate = trim($rawUrl);
    if ($candidate === '') {
        throw new Exception('Please provide a valid URL to scan.');
    }

    if (!preg_match('/^https?:\/\//i', $candidate)) {
        $candidate = 'https://' . $candidate;
    }

    if (filter_var($candidate, FILTER_VALIDATE_URL) === false) {
        throw new Exception('Invalid URL format. Example: https://example.com');
    }

    $parts = parse_url($candidate);
    if ($parts === false || empty($parts['scheme']) || empty($parts['host'])) {
        throw new Exception('URL must include a valid protocol (http/https) and hostname.');
    }

    $scheme = strtolower($parts['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        throw new Exception('Only HTTP and HTTPS URLs are supported.');
    }

    $host = strtolower($parts['host']);
    if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
        throw new Exception('Scanning localhost or internal hostnames is disabled for security (SSRF protection).');
    }

    $resolvedIp = '';

    if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
        if (!dast_is_public_ip($host)) {
            throw new Exception('Scanning private or reserved IP ranges is blocked (SSRF protection).');
        }
        $resolvedIp = $host;
    } else {
        $ips = [];

        $aRecords = @dns_get_record($host, DNS_A);
        if (is_array($aRecords)) {
            foreach ($aRecords as $rec) {
                if (!empty($rec['ip'])) {
                    $ips[] = $rec['ip'];
                }
            }
        }

        $aaaaRecords = @dns_get_record($host, DNS_AAAA);
        if (is_array($aaaaRecords)) {
            foreach ($aaaaRecords as $rec) {
                if (!empty($rec['ipv6'])) {
                    $ips[] = $rec['ipv6'];
                }
            }
        }

        if (empty($ips)) {
            $fallbackIp = @gethostbyname($host);
            if ($fallbackIp && $fallbackIp !== $host && filter_var($fallbackIp, FILTER_VALIDATE_IP)) {
                $ips[] = $fallbackIp;
            }
        }

        if (empty($ips)) {
            throw new Exception('Could not resolve DNS for hostname: ' . $host);
        }

        foreach ($ips as $ip) {
            if (!dast_is_public_ip($ip)) {
                throw new Exception('Target resolves to a private or reserved IP address and cannot be scanned (SSRF protection).');
            }
        }

        $resolvedIp = $ips[0];
    }

    return [
        'url' => $candidate,
        'host' => $host,
        'scheme' => $scheme,
        'port' => isset($parts['port']) ? (int)$parts['port'] : null,
        'path' => $parts['path'] ?? '/',
        'resolvedIp' => $resolvedIp,
    ];
}
