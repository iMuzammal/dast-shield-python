<?php
/**
 * Generates a standalone downloadable HTML security assessment report.
 */

function dast_h($str): string
{
    return htmlspecialchars((string)($str ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function dast_sev_color(string $sev): string
{
    switch ($sev) {
        case 'Critical': return '#ef4444';
        case 'High': return '#f97316';
        case 'Medium': return '#eab308';
        case 'Low': return '#3b82f6';
        default: return '#64748b';
    }
}

function dast_generate_html_report(array $scan): string
{
    $findingsHtml = '';
    foreach ($scan['findings'] ?? [] as $f) {
        $color = dast_sev_color($f['severity'] ?? 'Info');
        $findingsHtml .= '
      <div class="finding">
        <div class="finding-head">
          <span class="badge" style="background:' . $color . '">' . dast_h($f['severity'] ?? 'Info') . '</span>
          <strong>' . dast_h($f['title'] ?? '') . '</strong>
          <span class="owasp">' . dast_h($f['owasp'] ?? '') . '</span>
        </div>
        <p>' . dast_h($f['description'] ?? '') . '</p>
        <div class="meta-box"><strong>Evidence:</strong> <code>' . dast_h($f['evidence'] ?? '') . '</code></div>
        <div class="meta-box fix"><strong>Remediation:</strong> ' . dast_h($f['remediation'] ?? '') . '</div>
      </div>';
    }

    if ($findingsHtml === '') {
        $findingsHtml = '<p>No security issues detected in this non-destructive assessment.</p>';
    }

    $passedHtml = '';
    foreach ($scan['passed'] ?? [] as $p) {
        $passedHtml .= '<li><strong>' . dast_h($p['title'] ?? '') . '</strong> &mdash; <code>' . dast_h($p['evidence'] ?? '') . '</code></li>';
    }
    if ($passedHtml === '') {
        $passedHtml = '<li>None recorded.</li>';
    }

    $counts = $scan['stats']['counts'] ?? [];
    $targetUrl = dast_h($scan['target']['finalUrl'] ?? '');
    $hostname = dast_h($scan['target']['hostname'] ?? 'target');
    $scannedAt = dast_h($scan['scannedAt'] ?? '');
    $httpStatus = dast_h($scan['target']['httpStatus'] ?? 0);
    $durationMs = dast_h($scan['durationMs'] ?? 0);
    $grade = dast_h($scan['stats']['grade'] ?? 'F');
    $score = dast_h($scan['stats']['score'] ?? 0);
    $findingsCount = count($scan['findings'] ?? []);
    $passedCount = count($scan['passed'] ?? []);

    $cCrit = (int)($counts['Critical'] ?? 0);
    $cHigh = (int)($counts['High'] ?? 0);
    $cMed = (int)($counts['Medium'] ?? 0);
    $cLow = (int)($counts['Low'] ?? 0);
    $cInfo = (int)($counts['Info'] ?? 0);
    $cPass = (int)($counts['Passed'] ?? 0);

    $autofixHtml = '';
    if (!empty($scan['autofix']['hasFixes'])) {
        $htCode = dast_h($scan['autofix']['snippets']['htaccess'] ?? '');
        $autofixHtml = '<h2>Auto-Generated Remediation (.htaccess)</h2><pre style="background:#0f172a;color:#a5f3fc;padding:16px;border-radius:8px;overflow:auto;font-size:12px;">' . $htCode . '</pre>';
    }

    return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DAST Shield Security Report - {$hostname}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 960px; margin: 0 auto; background: #fff; border-radius: 12px; padding: 32px; box-shadow: 0 4px 20px rgba(0,0,0,0.06); }
    .header { display: flex; justify-content: space-between; align-items: center; border-bottom: 2px solid #e2e8f0; padding-bottom: 20px; margin-bottom: 24px; gap: 16px; flex-wrap: wrap; }
    .grade { font-size: 36px; font-weight: 800; padding: 10px 22px; border-radius: 12px; background: #0f172a; color: #38bdf8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .card { background: #f1f5f9; border-radius: 8px; padding: 14px; text-align: center; }
    .card h3 { margin: 0; font-size: 24px; }
    .card span { font-size: 12px; color: #475569; text-transform: uppercase; letter-spacing: 0.5px; }
    .finding { border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px; margin-bottom: 14px; }
    .finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 8px; }
    .badge { color: #fff; font-size: 12px; font-weight: 700; padding: 3px 10px; border-radius: 999px; }
    .owasp { margin-left: auto; font-size: 12px; color: #475569; background: #f1f5f9; padding: 3px 8px; border-radius: 6px; }
    .meta-box { background: #f8fafc; padding: 8px 12px; border-radius: 6px; margin-top: 8px; font-size: 13px; }
    .meta-box.fix { background: #ecfdf5; border-left: 3px solid #10b981; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }
    .footer { margin-top: 32px; font-size: 12px; color: #64748b; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 16px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1 style="margin:0 0 6px 0;">DAST Shield &mdash; Security Assessment Report</h1>
        <div><strong>Target:</strong> {$targetUrl}</div>
        <div><strong>Scanned At:</strong> {$scannedAt} | <strong>HTTP Status:</strong> {$httpStatus} | <strong>Duration:</strong> {$durationMs} ms</div>
      </div>
      <div class="grade">{$grade} ({$score}/100)</div>
    </div>

    <div class="grid">
      <div class="card"><h3 style="color:#ef4444">{$cCrit}</h3><span>Critical</span></div>
      <div class="card"><h3 style="color:#f97316">{$cHigh}</h3><span>High</span></div>
      <div class="card"><h3 style="color:#eab308">{$cMed}</h3><span>Medium</span></div>
      <div class="card"><h3 style="color:#3b82f6">{$cLow}</h3><span>Low</span></div>
      <div class="card"><h3 style="color:#64748b">{$cInfo}</h3><span>Info</span></div>
      <div class="card"><h3 style="color:#10b981">{$cPass}</h3><span>Passed</span></div>
    </div>

    <h2>Security Findings ({$findingsCount})</h2>
    {$findingsHtml}

    {$autofixHtml}

    <h2>Passed Security Controls ({$passedCount})</h2>
    <ul>{$passedHtml}</ul>

    <div class="footer">
      Generated by DAST Shield (PHP) &mdash; Non-Destructive Dynamic Application Security Testing &amp; Posture Scanner.
    </div>
  </div>
</body>
</html>
HTML;
}
