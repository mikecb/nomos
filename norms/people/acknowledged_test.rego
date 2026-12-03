package nomos.norms.people.acknowledged_test

import data.nomos.norms.people.acknowledged

item(met, since) := {"attrs": {"met": met, "document": "doc_pol_access", "required_version": 6, "required_since": since}}

test_accepted_conforms if {
	count(acknowledged.deviation) == 0 with input as {"today": "2026-12-31", "item": item(true, "2026-10-01")}
}

test_not_yet_due_conforms if {
	count(acknowledged.deviation) == 0 with input as {"today": "2026-10-14", "item": item(false, "2026-10-01")}
}

test_overdue_deviates if {
	some d in acknowledged.deviation with input as {"today": "2026-10-15", "item": item(false, "2026-10-01")}
	d.reason == "version 6 of doc_pol_access is not accepted, 14 days after it was required"
}
