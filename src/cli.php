<?php

declare(strict_types=1);

require_once __DIR__ . '/Models.php';
require_once __DIR__ . '/CidrMath.php';
require_once __DIR__ . '/ConfigParser.php';
require_once __DIR__ . '/TopologyAuditor.php';
require_once __DIR__ . '/SampleConfigs.php';

use WgAuditor\ConfigParser;
use WgAuditor\SampleConfigs;
use WgAuditor\TopologyAuditor;

$target = $argv[1] ?? '--sample';
$raw = ($target !== '--sample' && is_file($target))
    ? (string) file_get_contents($target)
    : SampleConfigs::defaultMeshWithIssues();

$profiles = ConfigParser::parseBundle($raw);
$report = TopologyAuditor::audit($profiles);

echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . PHP_EOL;
exit($report['summary']['critical'] > 0 ? 1 : 0);
