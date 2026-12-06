<?php

declare(strict_types=1);

namespace WgAuditor;

final class CidrMath
{
    /**
     * Parses an IPv4/IPv6 CIDR string into network, mask, prefix length, and protocol flag.
     *
     * @return array{network: int, mask: int, prefix: int, is_ipv6: bool}|null
     */
    public static function parseCidr(string $cidr): ?array
    {
        $trimmed = trim($cidr);
        if ($trimmed === '') {
            return null;
        }

        if (str_contains($trimmed, ':')) {
            $parts = explode('/', $trimmed, 2);
            $ip = $parts[0];
            $prefix = isset($parts[1]) ? (int) $parts[1] : 128;
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false || $prefix < 0 || $prefix > 128) {
                return null;
            }
            return ['network' => 0, 'mask' => 0, 'prefix' => $prefix, 'is_ipv6' => true];
        }

        $parts = explode('/', $trimmed, 2);
        $ip = $parts[0];
        $prefix = isset($parts[1]) ? (int) $parts[1] : 32;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || $prefix < 0 || $prefix > 32) {
            return null;
        }

        $ipLong = ip2long($ip);
        if ($ipLong === false) {
            return null;
        }

        $mask = $prefix === 0 ? 0 : ((0xFFFFFFFF << (32 - $prefix)) & 0xFFFFFFFF);
        $network = ($ipLong & $mask) & 0xFFFFFFFF;

        return [
            'network' => $network,
            'mask' => $mask,
            'prefix' => $prefix,
            'is_ipv6' => false,
        ];
    }

    public static function ipv4CidrsOverlap(string $cidrA, string $cidrB): bool
    {
        $a = self::parseCidr($cidrA);
        $b = self::parseCidr($cidrB);
        if ($a === null || $b === null || $a['is_ipv6'] || $b['is_ipv6']) {
            return false;
        }
        $minPrefix = min($a['prefix'], $b['prefix']);
        $sharedMask = $minPrefix === 0 ? 0 : ((0xFFFFFFFF << (32 - $minPrefix)) & 0xFFFFFFFF);
        return (($a['network'] & $sharedMask) & 0xFFFFFFFF) === (($b['network'] & $sharedMask) & 0xFFFFFFFF);
    }

    public static function isValidBase64Key(string $key): bool
    {
        $trimmed = trim($key);
        if (strlen($trimmed) !== 44 || !str_ends_with($trimmed, '=')) {
            return false;
        }
        $decoded = base64_decode($trimmed, true);
        return $decoded !== false && strlen($decoded) === 32;
    }
}
