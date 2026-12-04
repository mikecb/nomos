package nomos.norms.azure.storage_tls_test

import data.nomos.norms.azure.storage_tls

test_old if {
	count(storage_tls.deviation) == 1 with input as {"item": {"attrs": {"minimum_tls_version": "TLS1_0"}}}
}

test_current if {
	count(storage_tls.deviation) == 0 with input as {"item": {"attrs": {"minimum_tls_version": "TLS1_2"}}}
	count(storage_tls.deviation) == 0 with input as {"item": {"attrs": {"minimum_tls_version": "TLS1_3"}}}
}
