package nomos.norms.people.access_accepted_test

import data.nomos.norms.people.access_accepted

ack(met, since) := {"attrs": {"met": met, "document": "doc_pol_access", "required_version": 6, "required_since": since}}

test_all_accepted_conforms if {
	count(access_accepted.deviation) == 0 with input as {"today": "2026-12-31", "needs": {"required": [ack(true, "2026-10-01")]}}
}

test_nothing_required_conforms if {
	count(access_accepted.deviation) == 0 with input as {"today": "2026-12-31", "needs": {"required": []}}
}

test_not_yet_due_conforms if {
	count(access_accepted.deviation) == 0 with input as {"today": "2026-10-14", "needs": {"required": [ack(false, "2026-10-01")]}}
}

test_overdue_deviates if {
	some d in access_accepted.deviation with input as {"today": "2026-10-20", "needs": {"required": [ack(true, "2026-01-01"), ack(false, "2026-10-01")]}}
	d.reason == "held by someone who has not accepted version 6 of doc_pol_access, 19 days after it was required"
}
