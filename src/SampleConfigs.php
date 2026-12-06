<?php

declare(strict_types=1);

namespace WgAuditor;

final class SampleConfigs
{
    public static function defaultMeshWithIssues(): string
    {
        return <<<'CONF'
# --- NODE: hub-gateway-fra1 ---
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.1/24
ListenPort = 51820
MTU = 1420

[Peer]
# edge-worker-01
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = 8901234567890123456789012345678901234567890=
AllowedIPs = 10.66.0.0/24, 10.70.1.0/24
Endpoint = 198.51.100.14:51820
PersistentKeepalive = 25

[Peer]
# edge-worker-02 (overlapping AllowedIPs 10.66.0.2/32 inside 10.66.0.0/24!)
PublicKey = Tr0n1x999999999999999999999999999999999999A=
AllowedIPs = 10.66.0.2/32, 10.70.2.0/24
Endpoint = 203.0.113.88:51820

# --- NODE: mobile-ops-laptop ---
[Interface]
PrivateKey = KLmN0pQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQ=
Address = 10.66.0.9/32
MTU = 1480

[Peer]
PublicKey = bB1234567890123456789012345678901234567890B=
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.1:51820
PersistentKeepalive = 25
CONF;
    }

    public static function hardenedZeroTrustMesh(): string
    {
        return <<<'CONF'
# --- NODE: hub-gateway-fra1 ---
[Interface]
PrivateKey = YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=
Address = 10.66.0.1/24
ListenPort = 51820
MTU = 1420

[Peer]
PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=
PresharedKey = 8901234567890123456789012345678901234567890=
AllowedIPs = 10.66.0.2/32, 10.70.1.0/24
Endpoint = 198.51.100.14:51820
PersistentKeepalive = 25

[Peer]
PublicKey = Tr0n1x999999999999999999999999999999999999A=
PresharedKey = 7777777777777777777777777777777777777777778=
AllowedIPs = 10.66.0.3/32, 10.70.2.0/24
Endpoint = 203.0.113.88:51820
PersistentKeepalive = 25
CONF;
    }
}
