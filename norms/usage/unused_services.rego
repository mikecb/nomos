# METADATA
# title: The services a policy allows an AWS role are used
# description: >-
#   For each policy attached to an IAM role, the services it allows that
#   the role has not called in the last 90 days, by IAM's own account of the
#   role's use (service last accessed). That account is of the role, not of
#   each policy, and of services, not actions: a service counts as used
#   under every policy that allows it, and a policy that allows one action
#   of a service the role used is not asked here whether it allows more.
#   IAM's account needs no trail and sees data calls as it sees any other.
#   A service IAM did not list for the role is unknown, as is one whose only
#   allowed action is iam:PassRole, which is not a call of its own. A role
#   younger than the window is judged on the days it has existed. A role
#   people may assume is judged only where their use was read, and its
#   finding is theirs: read by the owner of what the grant is on, the
#   person and audit. A service-linked role, which AWS makes and defines
#   for itself and no one can narrow, is not judged: its grants conform.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       type: aws_role_policy
#     reads:
#       policy: one
#       grants_to: one
#       on: one
#     needs:
#       definition:
#         follow: [defined_by]
#         class: Role
#         reads: {allows: many, allows_except: one}
#       holder:
#         follow: [grants_to]
#         reads: {name: one, created: one, service_linked: one}
#       summary:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [of], direction: in, class: UsageSummary}
#         reads: {reported: one, service_reported: many, service_last_used: many, personal: one}
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.unused_services

window_days := 90

# IAM matches actions without regard to case.
allowed := {lower(a) | some p in input.needs.definition; some a in p.attrs.allows}

excepting if {
	some p in input.needs.definition
	p.attrs.allows_except == true
}

summaries := [s | some s in input.needs.summary; s.attrs.reported != null]

reported := min({s.attrs.reported | some s in summaries})

day_before(d, n) := substring(time.format(time.add_date(time.parse_ns("2006-01-02", d), 0, 0, 0 - n)), 0, 10)

created := h.attrs.created if {
	some h in input.needs.holder
	h.attrs.created != null
}

window_start := day_before(reported, window_days)

# Judged from when the role was made, where that is within the window.
from := created if {
	created > window_start
} else := window_start

listed := {lower(ns) | some s in summaries; some ns in s.attrs.service_reported}

# A service the role was last authorised to call within the window, by
# every summary read: the oldest summary bounds what is known.
used_since(ns, day) if {
	some s in summaries
	some pair in s.attrs.service_last_used
	lower(pair[0]) == ns
	pair[1] >= day
}

namespace(a) := lower(split(a, ":")[0])

# The services a policy allows: each action's namespace, or, for a pattern
# over namespaces, every service IAM listed that it matches.
services := {ns |
	some a in allowed
	not regex.match(`[*?]`, namespace(a))
	ns := namespace(a)
} | {ns |
	some a in allowed
	regex.match(`[*?]`, namespace(a))
	some ns in listed
	glob.match(namespace(a), null, ns)
}

actions_of(ns) := {a | some a in allowed; glob.match(namespace(a), null, ns)}

# What IAM's account cannot show: a service it did not list, or one whose
# only allowed action is not a call of its own.
not_a_call(ns) if {
	ns == "iam"
	actions_of(ns) == {"iam:passrole"}
}

seen(ns) if {
	listed[ns]
	not not_a_call(ns)
}

used := {ns | some ns in services; used_since(ns, from)}

unused := {ns | some ns in services; not used[ns]; seen(ns)}

unseen := {ns | some ns in services; not used[ns]; not seen(ns)}

personal if {
	some s in summaries
	s.attrs.personal == true
} else := false

# AWS's own role: no one in the account can change what it allows.
linked if {
	some h in input.needs.holder
	h.attrs.service_linked == true
}

decided if {
	not linked
	count(summaries) > 0
	not excepting
}

role := h.attrs.name if some h in input.needs.holder

else := input.item.attrs.grants_to

since_made := sprintf(" (the role was made on %v)", [created]) if from == created

else := ""

keep := sort({a | some a in allowed; some ns in used; glob.match(namespace(a), null, ns)})

keep_unseen := sort({a | some a in allowed; some ns in unseen; glob.match(namespace(a), null, ns)})

deviation contains d if {
	decided
	count(unused) > 0
	d := {
		"reason": sprintf(
			"role %v called %v of the %v services policy %v allows from %v to %v%v, by IAM's account of its use; not called: %v",
			[
				role, count(used), count(services), input.item.attrs.policy,
				from, reported, since_made, concat(", ", sort(unused)),
			],
		),
		"cites": ["policy", "grants_to", "on", "needs.definition", "needs.holder", "needs.summary"],
		"level": "service",
		"unused": count(unused),
		"personal": personal,
		"narrower": {
			"grant": input.item.attrs.policy,
			"to": role,
			"on": input.item.attrs.on,
			"keep": keep,
			"keep_unseen": keep_unseen,
			"drop": count(unused),
			"drop_services": sort(unused),
		},
	}
}

undecided contains {"reason": "IAM's account of the role's use has not been read (for a role people may assume, it is read only with their use)"} if {
	not linked
	count(summaries) == 0
	count(allowed) > 0
}

undecided contains {"reason": "the policy allows every action but those it names (NotAction), which cannot be listed"} if {
	not linked
	excepting
}

undecided contains d if {
	decided
	count(unused) == 0
	count(unseen) > 0
	d := {"reason": sprintf("%v of the services the policy allows are ones IAM's account of the role does not show", [count(unseen)])}
}
