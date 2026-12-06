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

$flawed = TopologyAuditor::audit(ConfigParser::parseBundle(SampleConfigs::defaultMeshWithIssues()));
$codes = array_column($flawed['findings'], 'code');

if (!in_array('CRYPTOKEY_ROUTE_CONFLICT', $codes, true)) {
    throw new RuntimeException('Expected CRYPTOKEY_ROUTE_CONFLICT on flawed sample mesh');
}
if (!in_array('MTU_FRAGMENTATION_RISK', $codes, true)) {
    throw new RuntimeException('Expected MTU_FRAGMENTATION_RISK on MTU=1480 mobile node');
}

$hardened = TopologyAuditor::audit(ConfigParser::parseBundle(SampleConfigs::hardenedZeroTrustMesh()));
if ($hardened['summary']['security_score'] !== 100) {
    throw new RuntimeException('Expected hardened zero-trust mesh to score 100/100');
}

echo "[PASS] TopologyAuditor cryptokey conflict, MTU hazard, and 100/100 hardened mesh tests passed.\n";
