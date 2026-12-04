package nomos.norms.gcp.service_account_keys_test

import data.nomos.norms.gcp.service_account_keys

test_a_key_deviates if {
	count(service_account_keys.deviation) == 1 with input as {"item": {"key": "gcp:service_account_key:p:k1", "attrs": {"disabled": false}}}
}
