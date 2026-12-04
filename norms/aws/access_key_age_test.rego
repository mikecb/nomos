package nomos.norms.aws.access_key_age_test

import data.nomos.norms.aws.access_key_age

test_old if {
	some d in access_key_age.deviation with input as {"today": "2026-12-03", "item": {"attrs": {"created": "2026-08-01"}}}
	contains(d.reason, "124 days")
}

test_ninety_days_is_still_in_time if {
	count(access_key_age.deviation) == 0 with input as {"today": "2026-12-03", "item": {"attrs": {"created": "2026-09-04"}}}
}
