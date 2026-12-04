# METADATA
# title: A service account uses what its role on the project grants
# description: >-
#   For each role a service account holds on a GCP project, the permissions
#   the role grants that the account did not use on the project in the
#   window its audit log was read for. An unused permission is an absence,
#   so it is known only where the log would have recorded its use: a
#   permission the log does not record (a read of data, where Data Access
#   logs were off) is neither used nor unused, and a grant on a project
#   whose log was not read is unknown. A permission is counted as used
#   under every grant that allows it.
# custom:
#   nomos:
#     select: {class: Entitlement, type: gcp_project_role, where: {member_type: serviceAccount}}
#     reads:
#       role: one
#       member: one
#       on: one
#     needs:
#       definition:
#         follow: [defined_by]
#         class: Role
#         reads: {permission: many}
#       window:
#         steps:
#           - {follow: [on]}
#           - {follow: [on], direction: in, class: UsageWindow}
#         reads: {window_from: one, window_to: one, unrecorded: many}
#       usage:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [of], direction: in, class: Usage}
#         reads: {on: one, used: many}
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.unused_permissions

granted := {p | some r in input.needs.definition; some p in r.attrs.permission}

windows := [w | some w in input.needs.window]

used := {p |
	some u in input.needs.usage
	u.attrs.on == input.item.attrs.on
	some p in u.attrs.used
}

hidden(p) if {
	some w in windows
	some g in w.attrs.unrecorded
	glob.match(g, null, p)
}

unused := {p | some p in granted; not p in used; not hidden(p)}

unseen := {p | some p in granted; not p in used; hidden(p)}

examples := array.slice(sort(unused), 0, 5)

deviation contains d if {
	count(windows) > 0
	count(unused) > 0
	w := windows[0]
	d := {
		"reason": sprintf(
			"%v used %v of the %v permissions of %v here from %v to %v; unused: %v%v",
			[
				input.item.attrs.member, count(granted & used), count(granted),
				input.item.attrs.role, w.attrs.window_from, w.attrs.window_to,
				concat(", ", examples), more,
			],
		),
		"cites": ["role", "on", "needs.definition", "needs.window", "needs.usage"],
		"level": "permission",
		"unused": count(unused),
	}
}

more := sprintf(" and %v more", [count(unused) - 5]) if count(unused) > 5

else := ""

undecided contains {"reason": "no audit log of the project's use has been read"} if {
	count(windows) == 0
}

undecided contains d if {
	count(windows) > 0
	count(unused) == 0
	count(unseen) > 0
	d := {"reason": sprintf("%v of the role's permissions are ones the log does not record", [count(unseen)])}
}
