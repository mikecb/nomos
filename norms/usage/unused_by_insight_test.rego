package nomos.norms.usage.unused_by_insight_test

import data.nomos.norms.usage.unused_by_insight as norm

# roles/storage.admin held by serviceAccount app on project p, with these
# needs over a default: IAM's insight on the binding, refreshed on
# 2026-11-30 over 90 days, in which app read objects and listed buckets.
grant(needs) := {
	"item": {"attrs": {"role": "roles/storage.admin", "member": "serviceAccount:app@p.iam.gserviceaccount.com", "on": "P", "conditional": false}},
	"needs": object.union(
		{
			"definition": [{"attrs": {"permission": ["storage.objects.get", "storage.objects.delete", "storage.buckets.list", "storage.buckets.delete"]}}],
			"insights": [insight({})],
		},
		needs,
	),
}

insight(over) := {"attrs": object.union(
	{
		"role": "roles/storage.admin",
		"member": "serviceAccount:app@p.iam.gserviceaccount.com",
		"conditional": false,
		"reported": "2026-11-30",
		"observed_days": 90,
		"exercised": ["storage.objects.get", "storage.buckets.list"],
		"inferred": [],
		"recommended_role": [],
	},
	over,
)}

test_unused_permissions_deviate if {
	some d in norm.deviation with input as grant({})
	d.reason == "serviceAccount:app@p.iam.gserviceaccount.com used 2 of the 4 permissions roles/storage.admin grants on P from 2026-09-01 to 2026-11-30, by IAM's account of its use; unused: storage.buckets.delete, storage.objects.delete"
	d.unused == 2
	d.personal == false
	d.narrower.keep == ["storage.buckets.list", "storage.objects.get"]
}

test_what_iam_infers_is_needed_is_not_unused if {
	x := grant({"insights": [insight({"inferred": ["storage.objects.delete", "storage.buckets.delete"]})]})
	count(norm.deviation) == 0 with input as x
	some u in norm.undecided with input as x
	u.reason == "2 of the role's permissions were not used but IAM infers they are needed"
}

test_an_insight_on_another_binding_says_nothing if {
	other := grant({"insights": [insight({"member": "serviceAccount:other@p.iam.gserviceaccount.com"})]})
	count(norm.deviation) == 0 with input as other
	some u in norm.undecided with input as other
	startswith(u.reason, "IAM has given no account of this binding's use")

	conditional := grant({"insights": [insight({"conditional": true})]})
	count(norm.deviation) == 0 with input as conditional
}

test_a_role_whose_permissions_are_not_known_is_undecided if {
	x := grant({"definition": []})
	some u in norm.undecided with input as x
	u.reason == "the role's permissions are not known"
}

test_a_role_used_whole_conforms if {
	whole := grant({"insights": [insight({"exercised": ["storage.objects.get", "storage.objects.delete", "storage.buckets.list", "storage.buckets.delete"]})]})
	count(norm.deviation) == 0 with input as whole
	count(norm.undecided) == 0 with input as whole
}

test_the_recommenders_roles_are_proposed if {
	x := grant({"insights": [insight({"recommended": "REPLACE_ROLE", "recommended_role": ["roles/storage.objectViewer"]})]})
	some d in norm.deviation with input as x
	d.narrower.recommended == "REPLACE_ROLE"
	d.narrower.recommended_roles == ["roles/storage.objectViewer"]
}

test_a_persons_binding_is_theirs if {
	x := grant({"insights": [insight({"personal": true})]})
	some d in norm.deviation with input as x
	d.personal == true
}
