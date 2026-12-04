package nomos.norms.gcp.service_account_key_age_test

import data.nomos.norms.gcp.service_account_key_age

test_old if {
	some d in service_account_key_age.deviation with input as {"today": "2026-12-04", "item": {"attrs": {"created": "2026-08-01"}}}
	contains(d.reason, "125 days")
}

test_ninety_days_is_still_in_time if {
	count(service_account_key_age.deviation) == 0 with input as {"today": "2026-12-04", "item": {"attrs": {"created": "2026-09-05"}}}
}
