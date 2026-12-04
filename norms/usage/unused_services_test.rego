package nomos.norms.usage.unused_services_test

import data.nomos.norms.usage.unused_services as norm

# Policy app-policy, attached to role app, with these needs over a default:
# IAM's account of app made on 2026-11-30, listing s3, sqs and ec2, of
# which it last called sqs on 2026-11-20 and ec2 in 2025.
grant(needs) := {
	"item": {"attrs": {"policy": "app-policy", "grants_to": "r", "on": "A"}},
	"needs": object.union(
		{
			"definition": [{"attrs": {"allows": ["s3:GetBucketTagging", "sqs:SendMessage", "ec2:Describe*"], "allows_except": false}}],
			"holder": [{"attrs": {"name": "app", "created": "2024-01-01"}}],
			"summary": [summary([["sqs", "2026-11-20"], ["ec2", "2025-06-01"]])],
		},
		needs,
	),
}

summary(last) := {"attrs": {
	"reported": "2026-11-30",
	"service_reported": ["s3", "sqs", "ec2", "iam"],
	"service_last_used": last,
}}

test_unused_services_deviate if {
	some d in norm.deviation with input as grant({})
	d.reason == "role app called 1 of the 3 services policy app-policy allows from 2026-09-01 to 2026-11-30, by IAM's account of its use; not called: ec2, s3"
	d.level == "service"
	d.unused == 2
	d.personal == false
	d.narrower.keep == ["sqs:sendmessage"]
	d.narrower.drop_services == ["ec2", "s3"]
}

test_services_used_in_the_window_conform if {
	whole := grant({"summary": [summary([["sqs", "2026-11-20"], ["ec2", "2026-09-02"], ["s3", "2026-10-01"]])]})
	count(norm.deviation) == 0 with input as whole
	count(norm.undecided) == 0 with input as whole
}

test_a_role_younger_than_the_window_is_judged_since_it_was_made if {
	# ec2 was last called before the window began, but after the role was
	# made: used.
	young := grant({
		"holder": [{"attrs": {"name": "app", "created": "2026-11-10"}}],
		"summary": [summary([["sqs", "2026-11-20"], ["ec2", "2026-11-11"]])],
	})
	some d in norm.deviation with input as young
	d.unused == 1
	contains(d.reason, "from 2026-11-10 to 2026-11-30 (the role was made on 2026-11-10)")
}

test_a_role_whose_summary_was_not_read_is_undecided if {
	none := grant({"summary": []})
	count(norm.deviation) == 0 with input as none
	some u in norm.undecided with input as none
	startswith(u.reason, "IAM's account of the role's use has not been read")
}

test_what_iam_does_not_list_or_cannot_show_is_not_unused if {
	p := grant({
		"definition": [{"attrs": {"allows": ["kms:Decrypt", "iam:PassRole"], "allows_except": false}}],
		"summary": [summary([])],
	})
	count(norm.deviation) == 0 with input as p
	some u in norm.undecided with input as p
	u.reason == "2 of the services the policy allows are ones IAM's account of the role does not show"
}

test_a_pattern_over_services_matches_what_iam_listed if {
	everything := grant({"definition": [{"attrs": {"allows": ["*"], "allows_except": false}}]})
	some d in norm.deviation with input as everything
	d.unused == 3
	endswith(d.reason, "not called: ec2, iam, s3")
	d.narrower.keep == ["*"]
}

test_a_role_people_may_assume_is_theirs if {
	theirs := grant({"summary": [object.union(summary([]), {"attrs": {"personal": true}})]})
	some d in norm.deviation with input as theirs
	d.personal == true
}

test_notaction_is_undecided if {
	x := grant({"definition": [{"attrs": {"allows": ["iam:*"], "allows_except": true}}]})
	count(norm.deviation) == 0 with input as x
	some u in norm.undecided with input as x
	startswith(u.reason, "the policy allows every action but")
}

test_a_service_linked_role_is_not_judged if {
	linked := grant({"holder": [{"attrs": {"name": "AWSServiceRoleForSupport", "created": "2024-01-01", "service_linked": true}}], "summary": []})
	count(norm.deviation) == 0 with input as linked
	count(norm.undecided) == 0 with input as linked
}

test_a_role_not_service_linked_is_still_judged if {
	unread := grant({"holder": [{"attrs": {"name": "app", "created": "2024-01-01", "service_linked": false}}], "summary": []})
	count(norm.undecided) == 1 with input as unread
}
