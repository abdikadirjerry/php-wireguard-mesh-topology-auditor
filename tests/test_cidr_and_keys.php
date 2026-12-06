<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/CidrMath.php';

use WgAuditor\CidrMath;

if (!CidrMath::ipv4CidrsOverlap('10.66.0.0/24', '10.66.0.2/32')) {
    throw new RuntimeException('Expected 10.66.0.0/24 and 10.66.0.2/32 to overlap');
}

if (CidrMath::ipv4CidrsOverlap('10.70.1.0/24', '10.70.2.0/24')) {
    throw new RuntimeException('Expected disjoint /24 subnets not to overlap');
}

if (!CidrMath::isValidBase64Key('YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=')) {
    throw new RuntimeException('Expected valid 32-byte Curve25519 key to pass');
}

if (CidrMath::isValidBase64Key('not-a-valid-wireguard-key')) {
    throw new RuntimeException('Expected malformed key to fail');
}

echo "[PASS] CidrMath overlap and Curve25519 key validation tests passed.\n";
