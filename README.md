# CipherMesh — WireGuard VPN Mesh Topology & Cryptokey-Routing Auditor (`php-wireguard-mesh-topology-auditor`)

A **stateless, database-free PHP 8.3+ developer tool** for auditing multi-node WireGuard (`wg0.conf`) VPN mesh topologies, detecting overlapping `AllowedIPs` cryptokey-routing conflicts, Curve25519 key collisions, MTU fragmentation hazards, and full-tunnel DNS leaks.

## Architecture
- `src/Models.php` — Strict-typed `WgInterfaceConfig`, `WgPeerConfig`, `WgNodeProfile`, and `AuditFinding` value objects.
- `src/CidrMath.php` — IPv4/IPv6 CIDR subnet bitmask parser, overlap detector, and 32-byte Base64 Curve25519 key validator.
- `src/ConfigParser.php` — Multi-node WireGuard INI bundle parser.
- `src/TopologyAuditor.php` — Cryptokey-routing conflict, duplicate `PrivateKey`, MTU (>1420B), missing `PresharedKey`, and DNS leak auditor.
- `public/index.php` — Stateless web workbench and JSON report endpoint (`?format=json`).

## Running Locally
```bash
php tests/test_cidr_and_keys.php && php tests/test_auditor.php && php tests/test_edge_cases.php
php -S 127.0.0.1:8090 -t public
```
