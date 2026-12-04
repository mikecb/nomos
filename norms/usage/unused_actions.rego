# METADATA
# title: What a policy allows a workload's AWS role is used
# description: >-
#   For each policy attached to an IAM role only AWS services may assume,
#   the actions and action patterns it allows that the role did not use, in
#   the window the account's CloudTrail was read for. An unused action is an
#   absence, so it is known only where the log of the account the role is in
#   was read and records the action: data events (S3 object reads, Lambda
#   invocations, DynamoDB item operations) only where the trail is set to
#   record them, and iam:PassRole never. A pattern is used if any action it
#   matches was used; whether it allows more than was used is not asked here.
#   A role's calls into another account are recorded there, so read that
#   account's log too, or its use there is missed. Resources, conditions and
#   Deny statements are not read: an action counts as allowed if any
#   statement allows it on anything.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       type: aws_role_policy
#       where: {member_type: workload_role}
#     reads:
#       policy: one
#       grants_to: one
#       on: one
#     needs:
#       definition:
#         follow: [defined_by]
#         class: Role
#         reads: {allows: many, allows_except: one}
#       windows:
#         steps:
#           - {follow: [on]}
#           - {follow: [on], direction: in, class: UsageWindow}
#         reads: {window_from: one, window_to: one, unrecorded: many}
#       holder:
#         follow: [grants_to]
#         reads: {name: one}
#       usage:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [of], direction: in, class: Usage}
#         reads: {used: many}
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.unused_actions

# IAM matches actions without regard to case.
allowed := {lower(a) | some p in input.needs.definition; some a in p.attrs.allows}

excepting if {
	some p in input.needs.definition
	p.attrs.allows_except == true
}

used := {lower(a) | some u in input.needs.usage; some a in u.attrs.used}

windows := input.needs.windows

from := max({w.attrs.window_from | some w in windows})

to := min({w.attrs.window_to | some w in windows})

# The actions used that the policy allows, as the log names them.
used_allowed := {u |
	some x in input.needs.usage
	some u in x.attrs.used
	some a in allowed
	glob.match(a, null, lower(u))
}

in_use(a) if {
	some u in used
	glob.match(a, null, u)
}

# Whether an action pattern and a pattern of what the log does not record
# could both match one action: never if their text before the first
# wildcard, or after the last, disagree. Otherwise taken to, which can only
# leave an absence unknown, never call one unused.
overlaps(a, g) if glob.match(a, null, g)

overlaps(a, g) if glob.match(g, null, a)

overlaps(a, g) if {
	wild(a)
	wild(g)
	prefixes(head(a), head(g))
	suffixes(tail(a), tail(g))
}

wild(s) if regex.match(`[*?]`, s)

head(s) := regex.split(`[*?]`, s)[0]

tail(s) := parts[count(parts) - 1] if parts := regex.split(`[*?]`, s)

prefixes(x, y) if startswith(x, y)

prefixes(x, y) if startswith(y, x)

suffixes(x, y) if endswith(x, y)

suffixes(x, y) if endswith(y, x)

hidden(a) if {
	some w in windows
	some g in w.attrs.unrecorded
	overlaps(a, lower(g))
}

unused := {a | some a in allowed; not in_use(a); not hidden(a)}

unseen := {a | some a in allowed; not in_use(a); hidden(a)}

decided if {
	count(windows) > 0
	from <= to
	not excepting
}

role := h.attrs.name if some h in input.needs.holder

else := input.item.attrs.grants_to

examples := array.slice(sort(unused), 0, 5)

more := sprintf(" and %v more", [count(unused) - 5]) if count(unused) > 5

else := ""

deviation contains d if {
	decided
	count(unused) > 0
	d := {
		"reason": sprintf(
			"role %v used %v of the %v actions and patterns policy %v allows, from %v to %v; unused: %v%v",
			[
				role, (count(allowed) - count(unused)) - count(unseen), count(allowed),
				input.item.attrs.policy, from, to, concat(", ", examples), more,
			],
		),
		"cites": ["policy", "grants_to", "on", "needs.definition", "needs.windows", "needs.holder", "needs.usage"],
		"level": "permission",
		"unused": count(unused),
		"narrower": {
			"grant": input.item.attrs.policy,
			"to": role,
			"on": input.item.attrs.on,
			"keep": sort(used_allowed),
			"keep_unseen": sort(unseen),
			"drop": count(unused),
		},
	}
}

undecided contains {"reason": "the audit log of the account the role is in has not been read"} if {
	count(windows) == 0
	count({a | some a in allowed; not in_use(a)}) > 0
}

undecided contains {"reason": "the audit logs read cover no common window"} if {
	count(windows) > 0
	from > to
}

undecided contains {"reason": "the policy allows every action but those it names (NotAction), which cannot be listed"} if {
	excepting
}

undecided contains d if {
	decided
	count(unused) == 0
	count(unseen) > 0
	d := {"reason": sprintf("%v of the policy's actions and patterns are ones the log does not record", [count(unseen)])}
}
