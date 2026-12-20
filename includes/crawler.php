<?php
/**
 * Safe Same-Origin Multi-Page Crawler
 * Discovers internal links on the target website (up to $maxPages) without
 * leaving the authorized domain or downloading binary/media files.
 */

require_once __DIR__ . '/http_client.php';

function dast_extract_internal_links(string $html, string $baseUrl, int $limit = 15): array
{
    if ($html === '') {
        return [];
    }

    $baseParts = parse_url($baseUrl);
    $baseHost = strtolower($baseParts['host'] ?? '');
    $baseScheme = strtolower($baseParts['scheme'] ?? 'https');
    if ($baseHost === '') {
        return [];
    }

    $skipExt = '/\.(jpg|jpeg|png|gif|svg|webp|ico|pdf|zip|rar|tar|gz|mp4|mp3|avi|css|js|woff|woff2|ttf|eot|xml|json)$/i';
    $found = [];

    if (preg_match_all('/<a\b[^>]*href=["\']([^"\'#]+)["\']/i', $html, $matches)) {
        foreach ($matches[1] as $rawHref) {
            $href = trim(html_entity_decode($rawHref, ENT_QUOTES, 'UTF-8'));
            if ($href === '' || preg_match('/^(mailto:|tel:|javascript:|data:)/i', $href)) {
                continue;
            }

            $abs = dast_resolve_redirect_url($baseUrl, $href);
            $parts = parse_url($abs);
            if ($parts === false || empty($parts['host'])) {
                continue;
            }

            $scheme = strtolower($parts['scheme'] ?? '');
            $host = strtolower($parts['host']);
            if (($scheme !== 'http' && $scheme !== 'https') || $host !== $baseHost) {
                continue;
            }

            $path = $parts['path'] ?? '/';
            if (preg_match($skipExt, $path)) {
                continue;
            }

            // Skip logout or destructive-sounding URLs for strict non-destructive safety
            if (preg_match('/(logout|signout|delete|remove|destroy|reset)/i', $path)) {
                continue;
            }

            $port = isset($parts['port']) ? ':' . $parts['port'] : '';
            $cleanUrl = $baseScheme . '://' . $host . $port . $path;
            $normalized = rtrim($cleanUrl, '/');
            if ($normalized === $baseScheme . '://' . $host . $port) {
                $cleanUrl = $normalized . '/';
            }

            if (!isset($found[$cleanUrl])) {
                $found[$cleanUrl] = true;
                if (count($found) >= $limit) {
                    break;
                }
            }
        }
    }

    return array_keys($found);
}
