package nomos.norms.usage.unused_permissions_test

import data.nomos.norms.usage.unused_permissions as norm

sa := "serviceAccount:app@p.iam.gserviceaccount.com"

grant(window, usage) := {
	"item": {"attrs": {"role": "roles/x", "member": sa, "on": "itm_P"}},
	"needs": {
		"definition": [{"attrs": {"permission": ["a.b.get", "a.b.list", "c.d.update"]}}],
		"window": window,
		"usage": usage,
	},
}

read(unrecorded) := [{"attrs": {"window_from": "2026-09-01", "window_to": "2026-11-30", "unrecorded": unrecorded}}]

used(project, permissions) := {"attrs": {"on": project, "used": permissions}}

test_unused_permissions_deviate if {
	ds := norm.deviation with input as grant(read([]), [used("itm_P", ["a.b.get"])])
	some d in ds
	d.reason == "serviceAccount:app@p.iam.gserviceaccount.com used 1 of the 3 permissions of roles/x here from 2026-09-01 to 2026-11-30; unused: a.b.list, c.d.update"
	d.unused == 2
}

test_a_grant_used_whole_conforms if {
	count(norm.deviation) == 0 with input as grant(read([]), [used("itm_P", ["a.b.get", "a.b.list", "c.d.update"])])
	count(norm.undecided) == 0 with input as grant(read([]), [used("itm_P", ["a.b.get", "a.b.list", "c.d.update"])])
}

test_use_on_another_project_is_not_use_here if {
	some d in norm.deviation with input as grant(read([]), [used("itm_Q", ["a.b.get", "a.b.list", "c.d.update"])])
	d.unused == 3
}

test_an_account_that_did_nothing_used_nothing if {
	some d in norm.deviation with input as grant(read([]), [])
	startswith(d.reason, concat("", [sa, " used 0 of the 3"]))
}

test_what_the_log_cannot_show_is_not_unused if {
	# Only c.d.update can be known unused.
	some d in norm.deviation with input as grant(read(["a.b.*"]), [])
	d.unused == 1

	# Nothing can: unknown, not a pass.
	count(norm.deviation) == 0 with input as grant(read(["*"]), [])
	some u in norm.undecided with input as grant(read(["*"]), [])
	u.reason == "3 of the role's permissions are ones the log does not record"
}

test_a_project_whose_log_was_not_read_is_undecided if {
	count(norm.deviation) == 0 with input as grant([], [])
	some u in norm.undecided with input as grant([], [])
	u.reason == "no audit log of the project's use has been read"
}
