package nomos.norms.usage.unused_actions_test

import data.nomos.norms.usage.unused_actions as norm

# Policy app-policy, attached to role app, with these needs over a default.
grant(needs) := {
	"item": {"attrs": {"policy": "app-policy", "grants_to": "r", "on": "A"}},
	"needs": object.union(
		{
			"definition": [{"attrs": {"allows": ["s3:GetBucketTagging", "sqs:SendMessage", "ec2:Describe*"], "allows_except": false}}],
			"windows": [window([])],
			"holder": [{"attrs": {"name": "app"}}],
			"usage": [],
		},
		needs,
	),
}

window(unrecorded) := {"attrs": {"window_from": "2026-11-01", "window_to": "2026-11-30", "unrecorded": unrecorded}}

used(actions) := {"usage": [{"attrs": {"used": actions}}]}

test_unused_actions_deviate if {
	some d in norm.deviation with input as grant(used(["sqs:SendMessage", "ec2:DescribeInstances"]))
	d.reason == "role app used 2 of the 3 actions and patterns policy app-policy allows, from 2026-11-01 to 2026-11-30; unused: s3:getbuckettagging"
	d.unused == 1
}

test_a_policy_used_whole_conforms if {
	whole := grant(used(["sqs:SendMessage", "ec2:DescribeVpcs", "s3:GetBucketTagging"]))
	count(norm.deviation) == 0 with input as whole
	count(norm.undecided) == 0 with input as whole
}

test_case_does_not_matter if {
	whole := grant(used(["SQS:sendmessage", "ec2:describevpcs", "s3:getBucketTagging"]))
	count(norm.deviation) == 0 with input as whole
}

test_a_log_not_read_is_undecided if {
	none := grant({"windows": []})
	count(norm.deviation) == 0 with input as none
	some u in norm.undecided with input as none
	u.reason == "the audit log of the account the role is in has not been read"
}

test_what_the_log_cannot_show_is_not_unused if {
	# s3:*Object* is not recorded: s3:Get* may have been used unseen,
	# s3:GetBucketTagging is recorded and was not.
	p := {"definition": [{"attrs": {"allows": ["s3:Get*", "s3:GetBucketTagging", "iam:PassRole"], "allows_except": false}}]}
	some d in norm.deviation with input as grant(object.union(p, {"windows": [window(["s3:*Object*", "iam:PassRole"])]}))
	d.unused == 1
	endswith(d.reason, "unused: s3:getbuckettagging")

	only_hidden := grant({
		"definition": [{"attrs": {"allows": ["s3:Get*", "iam:PassRole"], "allows_except": false}}],
		"windows": [window(["s3:*Object*", "iam:PassRole"])],
	})
	count(norm.deviation) == 0 with input as only_hidden
	some u in norm.undecided with input as only_hidden
	u.reason == "2 of the policy's actions and patterns are ones the log does not record"
}

test_patterns_that_cannot_meet_are_not_hidden if {
	p := {"definition": [{"attrs": {"allows": ["s3:List*", "sqs:*", "dynamodb:Describe*"], "allows_except": false}}]}
	some d in norm.deviation with input as grant(object.union(p, {"windows": [window(["s3:*Object*", "dynamodb:GetItem", "lambda:InvokeFunction"])]}))

	# s3:List* could be s3:ListObjects..., so it is hidden; the other two are not.
	d.unused == 2
}

test_not_action_is_undecided if {
	except := grant({"definition": [{"attrs": {"allows": [], "allows_except": true}}]})
	count(norm.deviation) == 0 with input as except
	some u in norm.undecided with input as except
	startswith(u.reason, "the policy allows every action but")
}

test_everything_allowed_is_used_if_anything_is if {
	star := grant(object.union(used(["sqs:SendMessage"]), {"definition": [{"attrs": {"allows": ["*"], "allows_except": false}}]}))
	count(norm.deviation) == 0 with input as star
	count(norm.undecided) == 0 with input as star
}

test_the_narrower_policy_keeps_what_was_used_and_what_cannot_be_seen if {
	p := {"definition": [{"attrs": {"allows": ["s3:Get*", "s3:GetBucketTagging", "ec2:Describe*", "sqs:*"], "allows_except": false}}]}
	some d in norm.deviation with input as grant(object.union(p, object.union(used(["ec2:DescribeInstances", "ec2:DescribeVpcs"]), {"windows": [window(["s3:*Object*"])]})))
	d.narrower == {
		"grant": "app-policy", "to": "app", "on": "A",
		"keep": ["ec2:DescribeInstances", "ec2:DescribeVpcs"],
		"keep_unseen": ["s3:get*"],
		"drop": 2,
	}
}
