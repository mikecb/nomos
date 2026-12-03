package nomos.norms.inventory.answered_test

import data.nomos.norms.inventory.answered

owner(person) := {"needs": {"owner": {"item": {"label": "platform"}, "person": person}}}

test_a_current_person_conforms if {
	count(answered.deviation) == 0 with input as owner({"label": "ana", "active": true})
}

test_someone_who_has_left_deviates if {
	some d in answered.deviation with input as owner({"label": "ana", "active": false})
	d.reason == "owned by ana, who has left"
}

test_a_team_without_a_lead_deviates if {
	some d in answered.deviation with input as owner(null)
	d.reason == "owned by platform, which no person answers for"
}

test_no_owner_is_another_norm if {
	count(answered.deviation) == 0 with input as {"needs": {"owner": null}}
}
