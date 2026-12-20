<?php
/**
 * Auto-Fix Code Generator
 * Generates tailored, ready-to-paste Apache (.htaccess), Nginx, and PHP remediation
 * snippets based strictly on the specific security findings detected in a scan.
 */

function dast_generate_autofix_pack(array $findings, array $libraryUpgrades = []): array
{
    $ids = [];
    foreach ($findings as $f) {
        if (!empty($f['id'])) {
            $ids[$f['id']] = true;
        }
    }

    $hasCookieIssue = false;
    foreach (array_keys($ids) as $fid) {
        if (strpos($fid, 'COOKIE-FLAGS-') === 0) {
            $hasCookieIssue = true;
            break;
        }
    }

    $htaccessLines = [];
    $nginxLines = [];
    $phpLines = [];
    $covered = [];

    // 1. HTTPS Redirect
    if (isset($ids['TLS-NO-HTTPS']) || isset($ids['TLS-NO-HTTP-REDIRECT'])) {
        $covered[] = 'Enforce HTTPS Redirect (301)';
        $htaccessLines[] = "# Force HTTPS redirect";
        $htaccessLines[] = "RewriteEngine On";
        $htaccessLines[] = "RewriteCond %{HTTPS} !=on";
        $htaccessLines[] = "RewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]";
        $htaccessLines[] = "";

        $nginxLines[] = "# Force HTTPS redirect (inside port 80 server block)";
        $nginxLines[] = "return 301 https://\$host\$request_uri;";
        $nginxLines[] = "";

        $phpLines[] = "// Enforce HTTPS redirect";
        $phpLines[] = "if (empty(\$_SERVER['HTTPS']) || \$_SERVER['HTTPS'] === 'off') {";
        $phpLines[] = "    header('Location: https://' . \$_SERVER['HTTP_HOST'] . \$_SERVER['REQUEST_URI'], true, 301);";
        $phpLines[] = "    exit;";
        $phpLines[] = "}";
        $phpLines[] = "";
    }

    // Security Headers Block
    $htHeaders = [];
    $ngHeaders = [];
    $phpHeaders = [];

    if (isset($ids['HDR-HSTS-MISSING']) || isset($ids['HDR-HSTS-WEAK'])) {
        $covered[] = 'Strict-Transport-Security (HSTS)';
        $htHeaders[] = '  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"';
        $ngHeaders[] = 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;';
        $phpHeaders[] = "header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');";
    }

    if (isset($ids['HDR-CSP-MISSING']) || isset($ids['HDR-CSP-UNSAFE'])) {
        $covered[] = 'Content-Security-Policy (CSP)';
        $htHeaders[] = '  Header always set Content-Security-Policy "default-src \'self\'; script-src \'self\'; style-src \'self\'; img-src \'self\' data:; object-src \'none\'; frame-ancestors \'self\';"';
        $ngHeaders[] = 'add_header Content-Security-Policy "default-src \'self\'; script-src \'self\'; style-src \'self\'; img-src \'self\' data:; object-src \'none\'; frame-ancestors \'self\';" always;';
        $phpHeaders[] = "header(\"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self';\");";
    }

    if (isset($ids['HDR-XFO-MISSING'])) {
        $covered[] = 'Clickjacking Protection (X-Frame-Options)';
        $htHeaders[] = '  Header always set X-Frame-Options "SAMEORIGIN"';
        $ngHeaders[] = 'add_header X-Frame-Options "SAMEORIGIN" always;';
        $phpHeaders[] = "header('X-Frame-Options: SAMEORIGIN');";
    }

    if (isset($ids['HDR-XCTO-MISSING'])) {
        $covered[] = 'MIME-Sniffing Protection (X-Content-Type-Options)';
        $htHeaders[] = '  Header always set X-Content-Type-Options "nosniff"';
        $ngHeaders[] = 'add_header X-Content-Type-Options "nosniff" always;';
        $phpHeaders[] = "header('X-Content-Type-Options: nosniff');";
    }

    if (isset($ids['HDR-REFERRER-MISSING'])) {
        $covered[] = 'Referrer-Policy';
        $htHeaders[] = '  Header always set Referrer-Policy "strict-origin-when-cross-origin"';
        $ngHeaders[] = 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;';
        $phpHeaders[] = "header('Referrer-Policy: strict-origin-when-cross-origin');";
    }

    if (isset($ids['HDR-PERMISSIONS-MISSING'])) {
        $covered[] = 'Permissions-Policy';
        $htHeaders[] = '  Header always set Permissions-Policy "geolocation=(), microphone=(), camera=()"';
        $ngHeaders[] = 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;';
        $phpHeaders[] = "header('Permissions-Policy: geolocation=(), microphone=(), camera=()');";
    }

    if (isset($ids['HDR-COOP-MISSING'])) {
        $covered[] = 'Cross-Origin-Opener-Policy (COOP)';
        $htHeaders[] = '  Header always set Cross-Origin-Opener-Policy "same-origin"';
        $ngHeaders[] = 'add_header Cross-Origin-Opener-Policy "same-origin" always;';
        $phpHeaders[] = "header('Cross-Origin-Opener-Policy: same-origin');";
    }

    if (isset($ids['INFO-SERVER-BANNER'])) {
        $covered[] = 'Hide Server / Technology Version Banners';
        $htHeaders[] = '  Header always unset X-Powered-By';
        $htHeaders[] = '  Header always unset Server';
        $ngHeaders[] = 'server_tokens off;';
        $ngHeaders[] = 'proxy_hide_header X-Powered-By;';
        $phpHeaders[] = "if (function_exists('header_remove')) { header_remove('X-Powered-By'); }";
    }

    if (isset($ids['CORS-WILDCARD-CREDS']) || isset($ids['CORS-WILDCARD'])) {
        $covered[] = 'Restrict Permissive CORS Policy';
        $htHeaders[] = '  # Replace with your trusted frontend origin';
        $htHeaders[] = '  Header always set Access-Control-Allow-Origin "https://yourdomain.com"';
        $ngHeaders[] = '# Replace with your trusted frontend origin';
        $ngHeaders[] = 'add_header Access-Control-Allow-Origin "https://yourdomain.com" always;';
        $phpHeaders[] = "header('Access-Control-Allow-Origin: https://yourdomain.com');";
    }

    if ($hasCookieIssue) {
        $covered[] = 'Harden Cookie Flags (HttpOnly, Secure, SameSite)';
        $htHeaders[] = '  Header edit Set-Cookie ^(.*)$ "$1; HttpOnly; Secure; SameSite=Lax"';
        $ngHeaders[] = '# Enforce cookie flags on upstream cookies';
        $ngHeaders[] = 'proxy_cookie_path / "/; HttpOnly; Secure; SameSite=Lax";';
        $phpHeaders[] = "session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);";
    }

    if (!empty($htHeaders)) {
        $htaccessLines[] = "# DAST Shield — Auto-Generated Security Headers (.htaccess)";
        $htaccessLines[] = "<IfModule mod_headers.c>";
        foreach ($htHeaders as $line) {
            $htaccessLines[] = $line;
        }
        $htaccessLines[] = "</IfModule>";
    }

    if (!empty($ngHeaders)) {
        $nginxLines[] = "# DAST Shield — Auto-Generated Security Config (inside server {} block)";
        foreach ($ngHeaders as $line) {
            $nginxLines[] = $line;
        }
    }

    if (!empty($phpHeaders)) {
        array_unshift($phpLines, "<?php", "// DAST Shield — Auto-Generated PHP Security Headers (include at top of entry file)");
        foreach ($phpHeaders as $line) {
            $phpLines[] = $line;
        }
    } elseif (!empty($phpLines)) {
        array_unshift($phpLines, "<?php");
    }

    $libraryLines = [];
    if (!empty($libraryUpgrades)) {
        $covered[] = 'Upgrade Outdated Frontend Libraries (' . count($libraryUpgrades) . ')';
        $libraryLines[] = "<!-- DAST Shield — Auto-Generated Library Upgrades (with SRI) -->";
        foreach ($libraryUpgrades as $snippet) {
            $libraryLines[] = "";
            $libraryLines[] = $snippet;
        }
    }

    $hasFixes = !empty($covered);

    return [
        'hasFixes' => $hasFixes,
        'coveredCount' => count($covered),
        'coveredItems' => $covered,
        'snippets' => [
            'htaccess' => !empty($htaccessLines) ? trim(implode("\n", $htaccessLines)) : "# All audited Apache/.htaccess security controls are already configured!",
            'nginx' => !empty($nginxLines) ? trim(implode("\n", $nginxLines)) : "# All audited Nginx security controls are already configured!",
            'php' => !empty($phpLines) ? trim(implode("\n", $phpLines)) : "<?php\n// All audited PHP security controls are already configured!",
            'libraries' => !empty($libraryLines) ? trim(implode("\n", $libraryLines)) : "<!-- No outdated frontend libraries or CMS version leaks were detected across crawled pages! -->",
        ],
    ];
}
