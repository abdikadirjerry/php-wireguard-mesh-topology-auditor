<?php

declare(strict_types=1);

namespace WgAuditor;

final class ConfigParser
{
    /**
     * Parses one or more INI-style WireGuard configurations separated by `# --- NODE: <name> ---` headers.
     *
     * @return list<WgNodeProfile>
     */
    public static function parseBundle(string $rawText): array
    {
        $blocks = preg_split('/^#\s*---\s*NODE:\s*(.+?)\s*---\s*$/m', $rawText, -1, PREG_SPLIT_DELIM_CAPTURE);
        if ($blocks === false \vert{}\vert{} count($blocks) <= 1) {
            return [self::parseSingleNode('wg0-primary', $rawText)];
        }

        $profiles = [];
        for ($i = 1; $i < count($blocks);$i += 2) {
            $nodeName = trim($blocks[$i]) ?: 'wg-node-' .$i;
            $body =$blocks[$i + 1] ?? '';$profiles[] = self::parseSingleNode($nodeName,$body);
        }
        return $profiles;
    }

    public static function parseSingleNode(string $nodeName, string$iniText): WgNodeProfile
    {
        $lines = preg_split('/\R/',$iniText) ?: [];
        $section = '';$ifaceData = [
            'PrivateKey' => '',
            'Address' => [],
            'ListenPort' => null,
            'MTU' => 1420,
            'DNS' => [],
        ];
        $rawPeers = [];$currentPeer = null;

        foreach ($lines as $rawLine) {$line = trim(preg_replace('/\s*[#;].*$/', '',$rawLine) ?? '');
            if ($line === '') {
                continue;
            }

            if (preg_match('/^\[(.+)\]$/', $line,$m) === 1) {
                if ($section === 'Peer' &&$currentPeer !== null) {
                    $rawPeers[] =$currentPeer;
                }
                $section = trim($m[1]);
                if ($section === 'Peer') {$currentPeer = [
                        'PublicKey' => '',
                        'PresharedKey' => '',
                        'AllowedIPs' => [],
                        'Endpoint' => null,
                        'PersistentKeepalive' => 0,
                    ];
                }
                continue;
            }

            if (!str_contains($line, '=')) {
                continue;
            }
            [$k, $v] = array_map('trim', explode('=',$line, 2));

            if ($section === 'Interface') {
                if ($k === 'PrivateKey') {
                    $ifaceData['PrivateKey'] =$v;
                } elseif ($k === 'Address') {
                    $ifaceData['Address'] = array_values(array_filter(array_map('trim', explode(',',$v))));
                } elseif ($k === 'ListenPort') {
                    $ifaceData['ListenPort'] = (int)$v;
                } elseif ($k === 'MTU') {
                    $ifaceData['MTU'] = (int)$v;
                } elseif ($k === 'DNS') {
                    $ifaceData['DNS'] = array_values(array_filter(array_map('trim', explode(',',$v))));
                }
            } elseif ($section === 'Peer' &&$currentPeer !== null) {
                if ($k === 'PublicKey') {
                    $currentPeer['PublicKey'] =$v;
                } elseif ($k === 'PresharedKey') {
                    $currentPeer['PresharedKey'] =$v;
                } elseif ($k === 'AllowedIPs') {
                    $currentPeer['AllowedIPs'] = array_values(array_filter(array_map('trim', explode(',',$v))));
                } elseif ($k === 'Endpoint') {$currentPeer['Endpoint'] = $v !== '' ?$v : null;
                } elseif ($k === 'PersistentKeepalive') {
                    $currentPeer['PersistentKeepalive'] = (int)$v;
                }
            }
        }

        if ($section === 'Peer' &&$currentPeer !== null) {
            $rawPeers[] =$currentPeer;
        }

        $iface = new WgInterfaceConfig(
            name: $nodeName,
            privateKey: $ifaceData['PrivateKey'],
            addresses: $ifaceData['Address'],
            listenPort: $ifaceData['ListenPort'],
            mtu: $ifaceData['MTU'],
            dns: $ifaceData['DNS'],
        );

        $peers = [];
        foreach ($rawPeers as$idx => $p) {$peers[] = new WgPeerConfig(
                label: 'peer-' . ($idx + 1),
                publicKey: $p['PublicKey'],
                hasPresharedKey: $p['PresharedKey'] !== '',
                allowedIps: $p['AllowedIPs'],
                endpoint: $p['Endpoint'],
                persistentKeepalive: $p['PersistentKeepalive'],
            );
        }

        return new WgNodeProfile($iface,$peers);
    }
}
