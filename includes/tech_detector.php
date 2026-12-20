<?php
/**
 * Outdated Frontend Library & CMS Component Detector (OWASP A06:2021)
 * Passively inspects HTML <script>, <link>, and <meta name="generator"> tags
 * to detect outdated libraries and generate modern upgrade snippets with SRI.
 */

function dast_detect_outdated_components(string $html, string $pageUrl): array
{
    $findings = [];
    $detected = [];
    $upgrades = [];

    if ($html === '') {
        return ['findings' => $findings, 'detected' => $detected, 'upgrades' => $upgrades];
    }

    // 1. jQuery version detection
    if (preg_match('/jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js/i', $html, $m)
        || preg_match('/jquery\/(\d+\.\d+\.\d+)\/jquery/i', $html, $m)) {
        $ver = $m[1];
        $isOld = version_compare($ver, '3.7.0', '<');
        $detected[] = ['name' => 'jQuery', 'version' => $ver, 'outdated' => $isOld, 'pageUrl' => $pageUrl];

        if ($isOld) {
            $sev = version_compare($ver, '3.5.0', '<') ? 'High' : 'Medium';
            $findings[] = [
                'id' => 'LIB-JQUERY-OUTDATED',
                'title' => "Outdated jQuery Library Detected (v{$ver})",
                'severity' => $sev,
                'category' => 'Outdated Components (OWASP A06)',
                'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
                'pageUrl' => $pageUrl,
                'description' => "jQuery v{$ver} is outdated. Versions prior to 3.5.0 contain known DOM XSS vulnerabilities (CVE-2020-11022 / CVE-2020-11023).",
                'evidence' => "Matched \"{$m[0]}\" on {$pageUrl}",
                'remediation' => 'Upgrade to jQuery 3.7.1 with Subresource Integrity (SRI). See the Auto-Fix Library Upgrades tab.',
            ];
            $upgrades['jquery'] = "<!-- Upgrade jQuery {$ver} -> 3.7.1 (with SRI) -->\n<script src=\"https://code.jquery.com/jquery-3.7.1.min.js\" integrity=\"sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=\" crossorigin=\"anonymous\"></script>";
        }
    }

    // 2. Bootstrap version detection
    if (preg_match('/bootstrap\/(\d+\.\d+\.\d+)\//i', $html, $m)
        || preg_match('/bootstrap[-.](\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)/i', $html, $m)) {
        $ver = $m[1];
        $isOld = version_compare($ver, '5.3.0', '<');
        $detected[] = ['name' => 'Bootstrap', 'version' => $ver, 'outdated' => $isOld, 'pageUrl' => $pageUrl];

        if ($isOld) {
            $sev = version_compare($ver, '4.0.0', '<') ? 'Medium' : 'Low';
            $findings[] = [
                'id' => 'LIB-BOOTSTRAP-OUTDATED',
                'title' => "Outdated Bootstrap Framework Detected (v{$ver})",
                'severity' => $sev,
                'category' => 'Outdated Components (OWASP A06)',
                'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
                'pageUrl' => $pageUrl,
                'description' => "Bootstrap v{$ver} is outdated or End-of-Life (Bootstrap 3.x & 4.x no longer receive security patches, including tooltip/popover XSS fixes).",
                'evidence' => "Matched \"{$m[0]}\" on {$pageUrl}",
                'remediation' => 'Upgrade to Bootstrap 5.3.3 with SRI attributes. See the Auto-Fix Library Upgrades tab.',
            ];
            $upgrades['bootstrap'] = "<!-- Upgrade Bootstrap {$ver} -> 5.3.3 (CSS + JS Bundle with SRI) -->\n<link href=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css\" rel=\"stylesheet\" integrity=\"sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH\" crossorigin=\"anonymous\">\n<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js\" integrity=\"sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz\" crossorigin=\"anonymous\"></script>";
        }
    }

    // 3. AngularJS 1.x (End-of-Life)
    if (preg_match('/angular(?:\.min)?\.js|angularjs\/(1\.\d+\.\d+)/i', $html, $m)) {
        $ver = $m[1] ?? '1.x';
        $detected[] = ['name' => 'AngularJS', 'version' => $ver, 'outdated' => true, 'pageUrl' => $pageUrl];
        $findings[] = [
            'id' => 'LIB-ANGULARJS-EOL',
            'title' => "End-of-Life AngularJS ({$ver}) Detected",
            'severity' => 'High',
            'category' => 'Outdated Components (OWASP A06)',
            'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
            'pageUrl' => $pageUrl,
            'description' => 'AngularJS 1.x reached End-of-Life in December 2021 and no longer receives security fixes.',
            'evidence' => "Matched \"{$m[0]}\" on {$pageUrl}",
            'remediation' => 'Migrate from AngularJS 1.x to a supported framework (modern Angular, React, or Vue 3).',
        ];
        $upgrades['angularjs'] = "<!-- AngularJS 1.x is End-of-Life: Migrate to modern Angular / React / Vue 3 -->\n<!-- Remove legacy angular.min.js script tags and replace with a supported framework build. -->";
    }

    // 4. Lodash < 4.17.21
    if (preg_match('/lodash(?:\/|[-.])(\d+\.\d+\.\d+)/i', $html, $m)) {
        $ver = $m[1];
        $isOld = version_compare($ver, '4.17.21', '<');
        $detected[] = ['name' => 'Lodash', 'version' => $ver, 'outdated' => $isOld, 'pageUrl' => $pageUrl];
        if ($isOld) {
            $findings[] = [
                'id' => 'LIB-LODASH-OUTDATED',
                'title' => "Vulnerable Outdated Lodash Detected (v{$ver})",
                'severity' => 'High',
                'category' => 'Outdated Components (OWASP A06)',
                'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
                'pageUrl' => $pageUrl,
                'description' => "Lodash versions below 4.17.21 are affected by Prototype Pollution and ReDoS vulnerabilities.",
                'evidence' => "Matched \"{$m[0]}\" on {$pageUrl}",
                'remediation' => 'Upgrade to Lodash 4.17.21 or use native ES6+ Array/Object methods.',
            ];
            $upgrades['lodash'] = "<!-- Upgrade Lodash {$ver} -> 4.17.21 -->\n<script src=\"https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js\" crossorigin=\"anonymous\"></script>";
        }
    }

    // 5. Moment.js (Legacy / Maintenance Mode)
    if (preg_match('/moment(?:\.min)?\.js|moment\.js\/(\d+\.\d+\.\d+)/i', $html, $m)) {
        $ver = $m[1] ?? 'legacy';
        $detected[] = ['name' => 'Moment.js', 'version' => $ver, 'outdated' => true, 'pageUrl' => $pageUrl];
        $findings[] = [
            'id' => 'LIB-MOMENT-LEGACY',
            'title' => 'Deprecated Legacy Library Moment.js Detected',
            'severity' => 'Low',
            'category' => 'Outdated Components (OWASP A06)',
            'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
            'pageUrl' => $pageUrl,
            'description' => 'Moment.js is officially in legacy maintenance mode and older versions had ReDoS vulnerabilities.',
            'evidence' => "Matched \"{$m[0]}\" on {$pageUrl}",
            'remediation' => 'Replace Moment.js with Day.js, Luxon, date-fns, or native Intl.DateTimeFormat.',
        ];
        $upgrades['moment'] = "<!-- Replace legacy Moment.js with lightweight Day.js -->\n<script src=\"https://cdn.jsdelivr.net/npm/dayjs@1.11.13/dayjs.min.js\" crossorigin=\"anonymous\"></script>";
    }

    // 6. Exposed CMS Meta Generator (WordPress / Joomla / Drupal)
    if (preg_match('/<meta\b[^>]*name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']/i', $html, $m)) {
        $gen = trim($m[1]);
        $detected[] = ['name' => 'CMS Generator', 'version' => $gen, 'outdated' => true, 'pageUrl' => $pageUrl];
        $findings[] = [
            'id' => 'CMS-GENERATOR-EXPOSED',
            'title' => "CMS Version Disclosed via Meta Generator ({$gen})",
            'severity' => 'Low',
            'category' => 'Outdated Components (OWASP A06)',
            'owasp' => 'A06:2021 - Vulnerable and Outdated Components',
            'pageUrl' => $pageUrl,
            'description' => 'The HTML exposes the exact CMS and version number via <meta name="generator">, making targeted version attacks easier.',
            'evidence' => "<meta name=\"generator\" content=\"{$gen}\"> on {$pageUrl}",
            'remediation' => 'Remove the meta generator tag and keep CMS core & plugins updated.',
        ];
        if (stripos($gen, 'wordpress') !== false) {
            $upgrades['wordpress_gen'] = "<!-- WordPress: Add this to functions.php to hide generator version -->\n<?php remove_action('wp_head', 'wp_generator'); ?>";
        }
    }

    return [
        'findings' => $findings,
        'detected' => $detected,
        'upgrades' => $upgrades,
    ];
}
