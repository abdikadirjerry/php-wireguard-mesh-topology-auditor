.PHONY: test serve cli

test:
	php tests/test_cidr_and_keys.php
	php tests/test_auditor.php
	php tests/test_edge_cases.php

serve:
	php -S 127.0.0.1:8090 -t public

cli:
	php src/cli.php --sample
