<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Models.php';
require_once __DIR__ . '/../src/CidrMath.php';
require_once __DIR__ . '/../src/ConfigParser.php';
require_once __DIR__ . '/../src/TopologyAuditor.php';
require_once __DIR__ . '/../src/SampleConfigs.php';

use WgAuditor\ConfigParser;
use WgAuditor\SampleConfigs;
use WgAuditor\TopologyAuditor;

$preset = $_POST['preset'] ?? $_GET['preset'] ?? '';
if ($preset === 'hardened') {$configInput = SampleConfigs::hardenedZeroTrustMesh();
} elseif (isset($_POST['config']) && is_string($_POST['config'])) {
    $configInput =$_POST['config'];
} else {
    $configInput = SampleConfigs::defaultMeshWithIssues();
}

$profiles = ConfigParser::parseBundle($configInput);
$report = TopologyAuditor::audit($profiles);

if (($_GET['format'] ?? '') === 'json') {
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    exit;
}

$summary = $report['summary'];$scoreColor = $summary['security_score'] >= 90 ? '#2dd4bf' : ($summary['security_score'] >= 65 ? '#facc15' : '#f43f5e');
?>
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CipherMesh // WireGuard VPN Mesh Topology &amp; Cryptokey-Routing Auditor</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { background: #060711; color: #f8fafc; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    .topbar { background: #03040a; border-bottom: 2px solid #2dd4bf; padding: 1rem 2rem; display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; }
    .brand { font-weight: 800; font-size: 1.05rem; letter-spacing: 0.05em; }
    .brand span { color: #2dd4bf; }
    .container { max-width: 1380px; margin: 0 auto; padding: 1.5rem 2rem 3rem; display: flex; flex-direction: column; gap: 1.5rem; }
    .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; }
    .card { background: #0f1224; border: 1px solid #1e2442; border-radius: 12px; padding: 1.2rem; }
    .kpi-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.07em; color: #94a3b8; }
    .kpi-val { font-family: ui-monospace, monospace; font-size: 1.45rem; font-weight: 800; margin-top: 0.25rem; }
    .workspace { display: grid; grid-template-columns: 1.05fr 1.25fr; gap: 1.25rem; }
    textarea { width: 100%; height: 340px; background: #060711; border: 1px solid #283059; color: #cbd5e1; border-radius: 8px; padding: 0.85rem; font-family: ui-monospace, monospace; font-size: 0.78rem; line-height: 1.5; }
    .btn { border: none; border-radius: 7px; padding: 0.55rem 0.9rem; font-size: 0.78rem; font-weight: 800; cursor: pointer; text-decoration: none; display: inline-block; }
    .btn-mint { background: #2dd4bf; color: #060711; }
    .btn-outline { background: transparent; border: 1px solid #334155; color: #cbd5e1; }
    .finding { border-radius: 8px; padding: 0.7rem 0.85rem; margin-bottom: 0.55rem; font-size: 0.8rem; border-left: 4px solid; background: #060711; }
    .sev-CRITICAL { border-color: #f43f5e; color: #fecdd3; }
    .sev-WARNING { border-color: #facc15; color: #fef08a; }
    .sev-INFO { border-color: #38bdf8; color: #bae6fd; }
    table { width: 100%; border-collapse: collapse; font-size: 0.78rem; font-family: ui-monospace, monospace; }
    th, td { padding: 0.55rem 0.65rem; border-bottom: 1px solid #1e2442; text-align: left; }
    th { color: #94a3b8; font-size: 0.7rem; text-transform: uppercase; background: #060711; }
    @media (max-width: 960px) { .kpi-grid { grid-template-columns: 1fr 1fr; } .workspace { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">CIPHER<span>MESH</span> // STATELESS WIREGUARD VPN TOPOLOGY &amp; CRYPTOKEY-ROUTING AUDITOR</div>
    <div style="display:flex; gap:0.6rem;">
      <a href="?preset=broken" class="btn btn-outline">Load Flawed Mesh</a>
      <a href="?preset=hardened" class="btn btn-outline">Load Hardened Mesh</a>
    </div>
  </header>

  <main class="container">
    <section class="kpi-grid">
      <div class="card">
        <div class="kpi-label">Mesh Security &amp; Routing Score</div>
        <div class="kpi-val" style="color: <?= $scoreColor ?>;"><?= $summary['security_score'] ?> / 100</div>
      </div>
      <div class="card">
        <div class="kpi-label">Nodes / Peer Tunnels</div>
        <div class="kpi-val" style="color: #2dd4bf;"><?= $summary['nodes'] ?> nodes / <?=$summary['peers'] ?> peers</div>
      </div>
      <div class="card">
        <div class="kpi-label">Critical Routing Conflicts</div>
        <div class="kpi-val" style="color: <?= $summary['critical'] > 0 ? '#f43f5e' : '#2dd4bf' ?>;"><?= $summary['critical'] ?> critical</div>
      </div>
      <div class="card">
        <div class="kpi-label">MTU / PSK / DNS Warnings</div>
        <div class="kpi-val" style="color: #facc15;"><?= $summary['warnings'] ?> warnings</div>
      </div>
    </section>

    <section class="workspace">
      <div class="card">
        <h2 style="font-size:0.95rem; margin-bottom:0.6rem;">Multi-Node WireGuard INI Bundle (<code>wg0.conf</code>)</h2>
        <form method="POST">
          <textarea name="config"><?= htmlspecialchars($configInput, ENT_QUOTES, 'UTF-8') ?></textarea>
          <div style="margin-top:0.75rem; display:flex; gap:0.6rem;">
            <button type="submit" class="btn btn-mint">Audit Cryptokey Topology</button>
          </div>
        </form>
      </div>

      <div class="card">
        <h2 style="font-size:0.95rem; margin-bottom:0.75rem;">Cryptokey-Routing &amp; Hardening Findings (<?= count($report['findings']) ?>)</h2>
        <?php if ($report['findings'] === []): ?>
          <p style="color:#2dd4bf; font-size:0.85rem;">Zero routing conflicts, key collisions, or MTU hazards detected.</p>
        <?php else: ?>
          <?php foreach ($report['findings'] as$f): ?>
            <div class="finding sev-<?= htmlspecialchars($f['severity'], ENT_QUOTES, 'UTF-8') ?>">
              <strong>[<?= htmlspecialchars($f['severity'], ENT_QUOTES, 'UTF-8') ?> :: <?= htmlspecialchars($f['code'], ENT_QUOTES, 'UTF-8') ?>]</strong>
              (<?= htmlspecialchars($f['node'], ENT_QUOTES, 'UTF-8') ?>) —
              <?= htmlspecialchars($f['message'], ENT_QUOTES, 'UTF-8') ?>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </section>

    <section class="card">
      <h2 style="font-size:0.95rem; margin-bottom:0.75rem;">Cryptokey AllowedIPs Routing Table</h2>
      <table>
        <thead>
          <tr>
            <th>Node</th>
            <th>Peer PublicKey</th>
            <th>Endpoint</th>
            <th>AllowedIPs</th>
            <th>PresharedKey</th>
            <th>Keepalive</th>
          </tr>
        </thead>
        <tbody>
          <?php foreach ($report['routes'] as$r): ?>
            <tr>
              <td style="color:#2dd4bf; font-weight:700;"><?= htmlspecialchars($r['node'], ENT_QUOTES, 'UTF-8') ?></td>
              <td><?= htmlspecialchars($r['peer'], ENT_QUOTES, 'UTF-8') ?></td>
              <td><?= htmlspecialchars($r['endpoint'], ENT_QUOTES, 'UTF-8') ?></td>
              <td style="color:#facc15;"><?= htmlspecialchars($r['allowed_ips'], ENT_QUOTES, 'UTF-8') ?></td>
              <td style="color:<?= $r['psk'] ? '#2dd4bf' : '#f43f5e' ?>;"><?= $r['psk'] ? 'ENABLED' : 'MISSING' ?></td>
              <td><?= $r['keepalive'] ?>s</td>
            </tr>
          <?php endforeach; ?>
        </tbody>
      </table>
    </section>
  </main>
</body>
</html>
