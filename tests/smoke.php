<?php

declare(strict_types=1);

use Xolli\AntiVpn\Services\IpLists;

require __DIR__ . '/../src/Services/IpLists.php';

$lists = new IpLists();
$compiled = $lists->compile(implode("\n", [
    '192.0.2.0/25',
    '192.0.2.128/25',
    '2001:db8:1::/48',
    '2001:db8:2::1/128',
    '# comment line',
]));

$assert = static function (bool $condition, string $message): void {
    if (!$condition) {
        throw new RuntimeException($message);
    }
};

$assert($compiled['count'] === 4, 'Expected all four CIDR entries to compile.');
$assert(count($compiled['v4']) === 1, 'Adjacent IPv4 ranges should merge.');
$assert(IpLists::inRanges($compiled, '192.0.2.0'), 'IPv4 range start should match.');
$assert(IpLists::inRanges($compiled, '192.0.2.255'), 'IPv4 range end should match.');
$assert(!IpLists::inRanges($compiled, '192.0.3.0'), 'IPv4 address outside the range must not match.');
$assert(IpLists::inRanges($compiled, '2001:db8:1::1'), 'IPv6 CIDR address should match.');
$assert(IpLists::inRanges($compiled, '2001:db8:1:ffff:ffff:ffff:ffff:ffff'), 'IPv6 CIDR upper bound should match.');
$assert(IpLists::inRanges($compiled, '2001:db8:2::1'), 'IPv6 /128 address should match.');
$assert(!IpLists::inRanges($compiled, '2001:db8:2::2'), 'IPv6 address outside the /128 must not match.');
$assert(!IpLists::inRanges($compiled, 'not-an-ip'), 'Invalid IP input must not match.');

echo "Anti-VPN IP range smoke tests passed.\n";
