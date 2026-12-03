package nomos.norms.aws.bucket_public_access_test

import data.nomos.norms.aws.bucket_public_access

off := {"block_public_acls": false, "ignore_public_acls": false, "block_public_policy": false, "restrict_public_buckets": false}

on := {"block_public_acls": true, "ignore_public_acls": true, "block_public_policy": true, "restrict_public_buckets": true}

test_off_everywhere if {
	count(bucket_public_access.deviation) == 4 with input as {"item": {"attrs": off}, "needs": {"account": [{"attrs": off}]}}
}

test_the_account_covers_the_bucket if {
	count(bucket_public_access.deviation) == 0 with input as {"item": {"attrs": off}, "needs": {"account": [{"attrs": on}]}}
}

test_the_bucket_alone if {
	count(bucket_public_access.deviation) == 0 with input as {"item": {"attrs": on}, "needs": {"account": [{"attrs": off}]}}
}

test_one_left_off if {
	some d in bucket_public_access.deviation with input as {
		"item": {"attrs": object.union(on, {"block_public_policy": false})},
		"needs": {"account": [{"attrs": object.union(on, {"block_public_policy": false})}]},
	}
	d.cites == ["block_public_policy", "needs.account"]
}
