package nomos.norms.azure.storage_https_test

import data.nomos.norms.azure.storage_https

test_http if {
	count(storage_https.deviation) == 1 with input as {"item": {"attrs": {"https_only": false}}}
}

test_https if {
	count(storage_https.deviation) == 0 with input as {"item": {"attrs": {"https_only": true}}}
}
