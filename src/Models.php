<?php

declare(strict_types=1);

namespace WgAuditor;

final class WgInterfaceConfig
{
    /**
     * @param list<string> $addresses
     * @param list<string> $dns
     */
    public function __construct(
        public readonly string $name,
        public readonly string $privateKey,
        public readonly array $addresses,
        public readonly ?int $listenPort,
        public readonly int $mtu,
        public readonly array $dns = [],
    ) {
    }
}

final class WgPeerConfig
{
    /**
     * @param list<string> $allowedIps
     */
    public function __construct(
        public readonly string $label,
        public readonly string $publicKey,
        public readonly bool $hasPresharedKey,
        public readonly array $allowedIps,
        public readonly ?string $endpoint,
        public readonly int $persistentKeepalive,
    ) {
    }
}

final class WgNodeProfile
{
    /**
     * @param list<WgPeerConfig> $peers
     */
    public function __construct(
        public readonly WgInterfaceConfig $interface,
        public readonly array $peers,
    ) {
    }
}

final class AuditFinding
{
    public function __construct(
        public readonly string $severity, // 'CRITICAL' | 'WARNING' | 'INFO'
        public readonly string $code,
        public readonly string $node,
        public readonly string $message,
    ) {
    }

    /**
     * @return array{severity: string, code: string, node: string, message: string}
     */
    public function toArray(): array
    {
        return [
            'severity' => $this->severity,
            'code' => $this->code,
            'node' => $this->node,
            'message' => $this->message,
        ];
    }
}
