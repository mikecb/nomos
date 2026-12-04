package nomos.norms.gcp.bucket_uniform_access_test

import data.nomos.norms.gcp.bucket_uniform_access

test_off if {
	count(bucket_uniform_access.deviation) == 1 with input as {"item": {"attrs": {"uniform_access": false}}}
}

test_on if {
	count(bucket_uniform_access.deviation) == 0 with input as {"item": {"attrs": {"uniform_access": true}}}
}
