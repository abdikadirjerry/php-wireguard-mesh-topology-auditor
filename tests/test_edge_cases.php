<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/Models.php';
require_once __DIR__ . '/../src/CidrMath.php';
require_once __DIR__ . '/../src/ConfigParser.php';
require_once __DIR__ . '/../src/TopologyAuditor.php';

use WgAuditor\ConfigParser;
use WgAuditor\TopologyAuditor;

$dupKeyIni = <<<'INI'
# --- NODE: alpha ---
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.99.0.1/24

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = 8901234567890123456789012345678901234567890=
AllowedIPs = 10.99.0.2/32

# --- NODE: beta ---
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.99.0.2/24

[Peer]
PublicKey = Tr0n1x999999999999999999999999999999999999A=
PresharedKey = 8901234567890123456789012345678901234567890=
AllowedIPs = 10.99.0.1/32
INI;

$report = TopologyAuditor::audit(ConfigParser::parseBundle($dupKeyIni));
$codes = array_column($report['findings'], 'code');

if (!in_array('DUPLICATE_PRIVATE_KEY', $codes, true)) {
    throw new RuntimeException('Expected DUPLICATE_PRIVATE_KEY across alpha and beta nodes');
}

echo "[PASS] Duplicate PrivateKey collision detection verified.\n";
