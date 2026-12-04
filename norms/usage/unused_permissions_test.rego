package nomos.norms.usage.unused_permissions_test

import data.nomos.norms.usage.unused_permissions as norm

sa := "serviceAccount:app@p.iam.gserviceaccount.com"

# A grant of roles/x on `on`, with these needs over a default of nothing.
grant(on, needs) := {
	"item": {"attrs": {"role": "roles/x", "member": sa, "member_type": "serviceAccount", "on": on}},
	"needs": object.union(
		{
			"definition": [{"attrs": {"permission": ["a.b.get", "a.b.list", "c.d.update"]}}],
			"below": [], "windows": [], "windows_below": [], "holder": [{"attrs": {"external_members": null}}],
			"members": [], "usage": [], "members_usage": [],
		},
		needs,
	),
}

window(on, unrecorded) := {"attrs": {"on": on, "window_from": "2026-09-01", "window_to": "2026-11-30", "unrecorded": unrecorded}}

used(on, permissions) := {"attrs": {"on": on, "used": permissions}}

read_p := {"windows": [window("P", [])]}

test_unused_permissions_deviate if {
	ds := norm.deviation with input as grant("P", object.union(read_p, {"usage": [used("P", ["a.b.get"])]}))
	some d in ds
	d.reason == "serviceAccount:app@p.iam.gserviceaccount.com used 1 of the 3 permissions of roles/x here from 2026-09-01 to 2026-11-30; unused: a.b.list, c.d.update"
	d.unused == 2
}

test_a_grant_used_whole_conforms if {
	whole := grant("P", object.union(read_p, {"usage": [used("P", ["a.b.get", "a.b.list", "c.d.update"])]}))
	count(norm.deviation) == 0 with input as whole
	count(norm.undecided) == 0 with input as whole
}

test_use_on_another_project_is_not_use_here if {
	some d in norm.deviation with input as grant("P", object.union(read_p, {"usage": [used("Q", ["a.b.get", "a.b.list", "c.d.update"])]}))
	d.unused == 3
}

test_an_account_that_did_nothing_used_nothing if {
	some d in norm.deviation with input as grant("P", read_p)
	startswith(d.reason, concat("", [sa, " used 0 of the 3"]))
}

test_what_the_log_cannot_show_is_not_unused if {
	# Only c.d.update can be known unused.
	some d in norm.deviation with input as grant("P", {"windows": [window("P", ["a.b.*"])]})
	d.unused == 1

	# Nothing can: unknown, not a pass.
	all_hidden := grant("P", {"windows": [window("P", ["*"])]})
	count(norm.deviation) == 0 with input as all_hidden
	some u in norm.undecided with input as all_hidden
	u.reason == "3 of the role's permissions are ones the log does not record"
}

test_a_log_not_read_is_undecided if {
	count(norm.deviation) == 0 with input as grant("P", {})
	some u in norm.undecided with input as grant("P", {})
	u.reason == "the audit logs of 1 of the 1 places the role holds on have not been read"
}

# Held on folder F, with project P and folder G under it.
folder(needs) := grant("F", object.union({"below": [{"key": "P"}, {"key": "G"}]}, needs))

every_log := {
	"windows": [window("F", [])],
	"windows_below": [window("P", []), window("G", [])],
}

test_on_a_folder_use_anywhere_under_it_counts if {
	whole := folder(object.union(every_log, {"usage": [used("P", ["a.b.get", "a.b.list"]), used("G", ["c.d.update"])]}))
	count(norm.deviation) == 0 with input as whole
	count(norm.undecided) == 0 with input as whole

	some d in norm.deviation with input as folder(object.union(every_log, {"usage": [used("P", ["a.b.get"])]}))
	contains(d.reason, "roles/x here and the 2 under it from")
	d.unused == 2
}

test_on_a_folder_every_log_under_it_is_needed if {
	partly := folder({"windows": [window("F", [])], "windows_below": [window("P", [])], "usage": [used("P", ["a.b.get"])]})
	count(norm.deviation) == 0 with input as partly
	some u in norm.undecided with input as partly
	u.reason == "the audit logs of 1 of the 3 places the role holds on have not been read"
}

test_windows_with_nothing_in_common_are_undecided if {
	late := {"attrs": {"on": "P", "window_from": "2026-12-01", "window_to": "2026-12-31", "unrecorded": []}}
	apart := folder({"windows": [window("F", [])], "windows_below": [late, window("G", [])]})
	count(norm.deviation) == 0 with input as apart
	some u in norm.undecided with input as apart
	u.reason == "the audit logs read cover no common window"
}

# Granted to a group, whose members are these.
group(needs) := object.union(
	grant("P", object.union(read_p, needs)),
	{"item": {"attrs": {"member": "group:ops@x.org", "member_type": "group"}}},
)

test_a_groups_service_accounts_use_counts if {
	accounts := {"members": [{"key": "sa1", "class": "Account"}, {"key": "sa2", "class": "Account"}]}
	some d in norm.deviation with input as group(object.union(accounts, {"members_usage": [used("P", ["a.b.get"]), used("P", ["a.b.list"])]}))
	startswith(d.reason, "group:ops@x.org used 2 of the 3")
}

test_a_group_with_people_is_undecided if {
	with_people := group({
		"members": [{"key": "sa1", "class": "Account"}, {"key": "ana", "class": "Person"}],
		"members_usage": [used("P", ["a.b.get"])],
	})
	count(norm.deviation) == 0 with input as with_people
	some u in norm.undecided with input as with_people
	u.reason == "1 of those it grants to are people or outside the directory, whose use is not read"

	# Unless what the accounts used is all of it.
	whole := group({
		"members": [{"key": "ana", "class": "Person"}],
		"members_usage": [used("P", ["a.b.get", "a.b.list", "c.d.update"])],
	})
	count(norm.undecided) == 0 with input as whole
	count(norm.deviation) == 0 with input as whole
}

test_members_from_outside_the_directory_are_undecided if {
	outsiders := group({"holder": [{"attrs": {"external_members": 2}}]})
	count(norm.deviation) == 0 with input as outsiders
	some u in norm.undecided with input as outsiders
	u.reason == "2 of those it grants to are people or outside the directory, whose use is not read"
}

test_the_narrower_role_keeps_what_was_used_and_what_cannot_be_seen if {
	some d in norm.deviation with input as grant("P", {"windows": [window("P", ["a.b.l*"])], "usage": [used("P", ["a.b.get"])]})
	d.narrower == {
		"grant": "roles/x", "to": sa, "on": "P",
		"keep": ["a.b.get"], "keep_unseen": ["a.b.list"], "drop": 1,
	}
}

read_people(on) := {"attrs": object.union(window(on, []).attrs, {"people_read": true})}

to_ana(needs) := object.union(
	grant("P", needs),
	{"item": {"attrs": {"member": "user:ana@x.org", "member_type": "user"}}},
)

test_a_persons_use_is_unknown_unless_read if {
	unread := to_ana(read_p)
	count(norm.deviation) == 0 with input as unread
	some u in norm.undecided with input as unread
	u.reason == "1 of those it grants to are people or outside the directory, whose use is not read"

	read := to_ana({"windows": [read_people("P")], "usage": [used("P", ["a.b.get"])]})
	some d in norm.deviation with input as read
	d.personal == true
	startswith(d.reason, "user:ana@x.org used 1 of the 3")
}

test_a_group_with_people_is_decided_where_their_use_was_read if {
	g := group({
		"windows": [read_people("P")],
		"members": [{"key": "ana", "class": "Person"}],
		"members_usage": [used("P", ["a.b.get"])],
	})
	some d in norm.deviation with input as g
	d.personal == true
	d.unused == 2
}

test_a_service_accounts_finding_is_not_personal if {
	some d in norm.deviation with input as grant("P", object.union(read_p, {"usage": [used("P", ["a.b.get"])]}))
	d.personal == false
}
