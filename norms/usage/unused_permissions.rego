# METADATA
# title: What a role grants a service account or a group is used
# description: >-
#   For each role a service account or a group holds on a GCP project,
#   folder or organisation, the permissions the role grants that nobody it
#   grants to used, there or anywhere under it, in the window the audit logs
#   were read for. An unused permission is an absence, so it is known only
#   where every log that would have recorded its use was read: the log of
#   what the role is held on and of every folder and project under it, each
#   recording the permission (a read of data is not recorded where Data
#   Access logs are off). And only where Nomos knows who it grants to: a
#   group's people, whose use is not read, and members from outside the
#   directory leave an absence unknown. A permission is counted as used under
#   every grant that allows it.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       type: [gcp_project_role, gcp_folder_role, gcp_organization_role]
#       where: {member_type: [serviceAccount, group]}
#     reads:
#       role: one
#       member: one
#       member_type: one
#       on: one
#     needs:
#       definition:
#         follow: [defined_by]
#         class: Role
#         reads: {permission: many}
#       below:
#         steps:
#           - {follow: [on]}
#           - {follow: [contains], depth: 10}
#         reads: {project_id: one}
#       windows:
#         steps:
#           - {follow: [on]}
#           - {follow: [on], direction: in, class: UsageWindow}
#         reads: {on: one, window_from: one, window_to: one, unrecorded: many}
#       windows_below:
#         steps:
#           - {follow: [on]}
#           - {follow: [contains], depth: 10}
#           - {follow: [on], direction: in, class: UsageWindow}
#         reads: {on: one, window_from: one, window_to: one, unrecorded: many}
#       holder:
#         follow: [grants_to]
#         reads: {external_members: one}
#       members:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [member_of], direction: in, depth: 10}
#       usage:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [of], direction: in, class: Usage}
#         reads: {on: one, used: many}
#       members_usage:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [member_of], direction: in, depth: 10}
#           - {follow: [of], direction: in, class: Usage}
#         reads: {on: one, used: many}
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.unused_permissions

granted := {p | some r in input.needs.definition; some p in r.attrs.permission}

# Where the role holds: what it is held on, and everything under it.
reach := {input.item.attrs.on} | {b.key | some b in input.needs.below}

windows := [w | some w in array.concat(input.needs.windows, input.needs.windows_below)]

unread := {n | some n in reach; not read(n)}

read(n) if {
	some w in windows
	w.attrs.on == n
}

# The window every log read covers: from the latest start to the earliest end.
from := max({w.attrs.window_from | some w in windows})

to := min({w.attrs.window_to | some w in windows})

used := {p |
	some u in array.concat(input.needs.usage, input.needs.members_usage)
	u.attrs.on in reach
	some p in u.attrs.used
}

hidden(p) if {
	some w in windows
	some g in w.attrs.unrecorded
	glob.match(g, null, p)
}

# Who the grant reaches whose use is not read: people, and members the
# directory does not name.
people := {m.key | some m in input.needs.members; m.class == "Person"}

outside := sum([n | some h in input.needs.holder; n := h.attrs.external_members; is_number(n)])

unread_holders := count(people) + outside

unused := {p | some p in granted; not p in used; not hidden(p)}

unseen := {p | some p in granted; not p in used; hidden(p)}

decided if {
	count(unread) == 0
	from <= to
	unread_holders == 0
}

examples := array.slice(sort(unused), 0, 5)

more := sprintf(" and %v more", [count(unused) - 5]) if count(unused) > 5

else := ""

under := sprintf(" and the %v under it", [count(reach) - 1]) if count(reach) > 1

else := ""

deviation contains d if {
	decided
	count(unused) > 0
	d := {
		"reason": sprintf(
			"%v used %v of the %v permissions of %v here%v from %v to %v; unused: %v%v",
			[
				input.item.attrs.member, count(granted & used), count(granted),
				input.item.attrs.role, under, from, to, concat(", ", examples), more,
			],
		),
		"cites": ["role", "on", "member_type", "needs.definition", "needs.below", "needs.windows", "needs.windows_below", "needs.holder", "needs.members", "needs.usage", "needs.members_usage"],
		"level": "permission",
		"unused": count(unused),
		"narrower": {
			"grant": input.item.attrs.role,
			"to": input.item.attrs.member,
			"on": input.item.attrs.on,
			"keep": sort(granted & used),
			"keep_unseen": sort(unseen),
			"drop": count(unused),
		},
	}
}

undecided contains {"reason": sprintf("the audit logs of %v of the %v places the role holds on have not been read", [count(unread), count(reach)])} if {
	count(unread) > 0
	count(granted - used) > 0
}

undecided contains {"reason": "the audit logs read cover no common window"} if {
	count(unread) == 0
	from > to
}

undecided contains {"reason": sprintf("%v of those it grants to are people or outside the directory, whose use is not read", [unread_holders])} if {
	count(unread) == 0
	unread_holders > 0
	count(granted - used) > 0
}

undecided contains d if {
	decided
	count(unused) == 0
	count(unseen) > 0
	d := {"reason": sprintf("%v of the role's permissions are ones the log does not record", [count(unseen)])}
}
