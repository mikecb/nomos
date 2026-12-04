package nomos.norms.gcp.bucket_public_test

import data.nomos.norms.gcp.bucket_public

test_public if {
	count(bucket_public.deviation) == 2 with input as {"item": {"attrs": {"public_to": ["allUsers roles/storage.objectViewer", "allAuthenticatedUsers READER (ACL)"]}}}
}

test_private if {
	count(bucket_public.deviation) == 0 with input as {"item": {"attrs": {"public_to": []}}}
}
