<?php

declare(strict_types=1);

namespace WgAuditor;

final class TopologyAuditor
{
    /**
     * @param list<WgNodeProfile> $profiles
     * @return array{
     *   summary: array{nodes: int, peers: int, critical: int, warnings: int, security_score: int},
     *   findings: list<array{severity: string, code: string, node: string, message: string}>,
     *   routes: list<array{node: string, peer: string, endpoint: string, allowed_ips: string, psk: bool, keepalive: int}>
     * }
     */
    public static function audit(array $profiles): array
    {
        /** @var list<AuditFinding> $findings */
        $findings = [];$routes = [];
        $seenPrivateKeys = [];$totalPeers = 0;

        foreach ($profiles as$profile) {
            $iface =$profile->interface;
            $nodeName =$iface->name;

            if (!CidrMath::isValidBase64Key($iface->privateKey)) {$findings[] = new AuditFinding(
                    'CRITICAL',
                    'INVALID_PRIVATE_KEY',
                    $nodeName,
                    'Interface PrivateKey is missing or not a valid 32-byte Base64 Curve25519 key.'
                );
            } else {
                if (isset($seenPrivateKeys[$iface->privateKey])) {$findings[] = new AuditFinding(
                        'CRITICAL',
                        'DUPLICATE_PRIVATE_KEY',
                        $nodeName,
                        "PrivateKey collision detected with node '{$seenPrivateKeys[$iface->privateKey]}'. Handshakes will fail."
                    );
                }
                $seenPrivateKeys[$iface->privateKey] =$nodeName;
            }

            if ($iface->mtu > 1420) {$findings[] = new AuditFinding(
                    'WARNING',
                    'MTU_FRAGMENTATION_RISK',
                    $nodeName,
                    "Interface MTU {$iface->mtu} exceeds 1420B (1500B Ethernet minus 80B WireGuard IPv6/UDP overhead); risk of PMTU blackholes."
                );
            }

            if ($iface->addresses === []) {$findings[] = new AuditFinding(
                    'CRITICAL',
                    'MISSING_INTERFACE_ADDRESS',
                    $nodeName,
                    'Interface defines no tunnel IPv4/IPv6 Address CIDR.'
                );
            }

            /** @var list<array{peer: string, cidr: string}> $nodeAllowedCidrs */$nodeAllowedCidrs = [];

            foreach ($profile->peers as$peer) {
                $totalPeers++;$routes[] = [
                    'node' => $nodeName,
                    'peer' => substr($peer->publicKey, 0, 12) . '...', 'endpoint' =>$peer->endpoint ?? 'dynamic (roaming)',
                    'allowed_ips' => implode(', ', $peer->allowedIps) ?: 'NONE',
                    'psk' => $peer->hasPresharedKey,
                    'keepalive' => $peer->persistentKeepalive,
                ];

                if (!CidrMath::isValidBase64Key($peer->publicKey)) {$findings[] = new AuditFinding(
                        'CRITICAL',
                        'INVALID_PEER_PUBKEY',
                        $nodeName,
                        "{$peer->label} has an invalid 44-character Base64 PublicKey."
                    );
                }

                if (!$peer->hasPresharedKey) {$findings[] = new AuditFinding(
                        'WARNING',
                        'MISSING_PRESHARED_KEY',
                        $nodeName,
                        "{$peer->label} omits PresharedKey (no post-quantum symmetric key defense layer)."
                    );
                }

                if ($peer->endpoint === null && $peer->persistentKeepalive === 0) {$findings[] = new AuditFinding(
                        'INFO',
                        'NO_KEEPALIVE_ON_DYNAMIC_PEER',
                        $nodeName,
                        "{$peer->label} has no static Endpoint and PersistentKeepalive=0; NAT mappings may expire."
                    );
                }

                if ($peer->allowedIps === []) {$findings[] = new AuditFinding(
                        'CRITICAL',
                        'EMPTY_ALLOWED_IPS',
                        $nodeName,
                        "{$peer->label} defines empty AllowedIPs — cryptokey router will drop all packets for this peer."
                    );
                }

                foreach ($peer->allowedIps as$cidr) {
                    if (CidrMath::parseCidr($cidr) === null) {$findings[] = new AuditFinding(
                            'CRITICAL',
                            'MALFORMED_ALLOWED_CIDR',
                            $nodeName,
                            "{$peer->label} contains malformed CIDR '{$cidr}'."
                        );
                        continue;
                    }

                    if ($cidr === '0.0.0.0/0' && $iface->dns === []) {$findings[] = new AuditFinding(
                            'WARNING',
                            'FULL_TUNNEL_DNS_LEAK_RISK',
                            $nodeName,
                            "{$peer->label} routes 0.0.0.0/0 (full tunnel) without explicit Interface DNS override."
                        );
                    }

                    foreach ($nodeAllowedCidrs as$existing) {
                        if (CidrMath::ipv4CidrsOverlap($existing['cidr'], $cidr)) {$findings[] = new AuditFinding(
                                'CRITICAL',
                                'CRYPTOKEY_ROUTE_CONFLICT',
                                $nodeName,
                                "AllowedIPs overlap on {$nodeName}: {$peer->label} ({$cidr}) collides with {$existing['peer']} ({$existing['cidr']}). WireGuard silently hijacks overlapping routes!"
                            );
                        }
                    }

                    $nodeAllowedCidrs[] = ['peer' => $peer->label, 'cidr' =>$cidr];
                }
            }
        }

        $criticalCount = count(array_filter($findings, static fn(AuditFinding$f): bool => $f->severity === 'CRITICAL'));$warningCount = count(array_filter($findings, static fn(AuditFinding$f): bool => $f->severity === 'WARNING'));$score = max(0, 100 - ($criticalCount * 22) - ($warningCount * 7));

        return [
            'summary' => [
                'nodes' => count($profiles),
                'peers' => $totalPeers,
                'critical' => $criticalCount,
                'warnings' => $warningCount,
                'security_score' => $score,
            ],
            'findings' => array_map(static fn(AuditFinding $f): array => $f->toArray(),$findings),
            'routes' => $routes,
        ];
    }
}
