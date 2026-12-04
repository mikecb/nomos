package nomos.norms.usage.dormant_access_test

import data.nomos.norms.usage.dormant_access as norm

# roles/editor on project P held by ana, with these needs over a default:
# Okta, read on 2026-11-30, says she last signed in on 2026-07-01.
grant(needs) := {
	"item": {"attrs": {"on": "P", "grants_to": "a", "role": "roles/editor"}},
	"needs": object.union(
		{
			"holder": [{"attrs": {"name": "Ana", "verified_email": "ana@example.org"}}],
			"sign_in": [okta({"last_sign_in": "2026-07-01"})],
		},
		needs,
	),
}

okta(over) := {"attrs": object.union({"source": "okta", "reported": "2026-11-30", "account_created": "2024-01-01"}, over)}

test_a_person_who_has_not_signed_in_holds_unused_access if {
	some d in norm.deviation with input as grant({})
	d.reason == "Ana, who holds roles/editor on P, last signed in on 2026-07-01, more than 90 days before 2026-11-30, by okta"
	d.personal == true
	d.level == "grant"
}

test_a_recent_sign_in_conforms if {
	x := grant({"sign_in": [okta({"last_sign_in": "2026-11-02"})]})
	count(norm.deviation) == 0 with input as x
	count(norm.undecided) == 0 with input as x
}

test_the_latest_sign_in_in_any_directory_counts if {
	x := grant({"sign_in": [
		okta({"last_sign_in": "2026-07-01"}),
		{"attrs": {"source": "entra", "reported": "2026-11-29", "last_sign_in": "2026-11-20"}},
	]})
	count(norm.deviation) == 0 with input as x
}

test_never_signed_in_deviates_unless_the_account_is_young if {
	never := grant({"sign_in": [{"attrs": {"source": "okta", "reported": "2026-11-30", "account_created": "2024-01-01"}}]})
	some d in norm.deviation with input as never
	contains(d.reason, "has never signed in, by okta, and the account was made on 2024-01-01")

	young := grant({"sign_in": [{"attrs": {"source": "okta", "reported": "2026-11-30", "account_created": "2026-11-20"}}]})
	count(norm.deviation) == 0 with input as young
	count(norm.undecided) == 0 with input as young

	unknown_age := grant({"sign_in": [{"attrs": {"source": "okta", "reported": "2026-11-30"}}]})
	some u in norm.undecided with input as unknown_age
	u.reason == "the holder has never signed in, but when their account was made is not known"
}

test_no_directory_read_is_undecided if {
	x := grant({"sign_in": []})
	count(norm.deviation) == 0 with input as x
	some u in norm.undecided with input as x
	startswith(u.reason, "no directory's account of the holder's sign-ins")
}
