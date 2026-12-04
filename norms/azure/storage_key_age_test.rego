package nomos.norms.azure.storage_key_age_test

import data.nomos.norms.azure.storage_key_age

test_one_old_key if {
	ds := storage_key_age.deviation with input as {"today": "2026-12-04", "item": {"attrs": {"key1_created": "2026-01-01", "key2_created": "2026-11-01"}}}
	count(ds) == 1
	some d in ds
	startswith(d.reason, "key1 made 337 days ago")
}

test_no_date if {
	count(storage_key_age.deviation) == 2 with input as {"today": "2026-12-04", "item": {"attrs": {"key1_created": null, "key2_created": null}}}
}
