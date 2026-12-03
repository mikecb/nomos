package nomos.norms.aws.bucket_transport_test

import data.nomos.norms.aws.bucket_transport

test_plain_http_allowed if {
	count(bucket_transport.deviation) == 1 with input as {"item": {"attrs": {"denies_insecure_transport": false}}}
}

test_refused if {
	count(bucket_transport.deviation) == 0 with input as {"item": {"attrs": {"denies_insecure_transport": true}}}
}
