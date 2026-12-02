package nomos.norms.github.secret_scanning_test

import data.nomos.norms.github.secret_scanning

test_conforms if {
	count(secret_scanning.deviation) == 0 with input as {"item": {"attrs": {"secret_scanning": true, "secret_scanning_push_protection": true}}}
}

test_deviates if {
	count(secret_scanning.deviation) == 1 with input as {"item": {"attrs": {"secret_scanning": true, "secret_scanning_push_protection": false}}}
}
