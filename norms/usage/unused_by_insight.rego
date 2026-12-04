# METADATA
# title: What a role grants on GCP is used, by Google's own account
# description: >-
#   For each role a service account, a group or a person holds on a GCP
#   project, folder or organisation, the permissions the role grants that
#   the member neither exercised nor is inferred to need, by IAM's policy
#   insight on that binding: Google's own account of its authorisation over
#   the period it observed, usually 90 days. It needs no audit log, and it
#   is of the binding itself. A permission IAM infers the member needs is
#   not called unused. Where IAM has given no insight on the binding, or the
#   role's permissions are not known, the binding is unknown. A person's or
#   a group's use is read only where asked, and its finding is theirs: read
#   by the owner of what the grant is on, the person and audit. Where the
#   Recommender would replace the role, the roles it would grant instead are
#   proposed with it.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       type: [gcp_project_role, gcp_folder_role, gcp_organization_role]
#       where: {member_type: [serviceAccount, group, user]}
#     reads:
#       role: one
#       member: one
#       on: one
#       conditional: one
#     needs:
#       definition:
#         follow: [defined_by]
#         class: Role
#         reads: {permission: many}
#       insights:
#         steps:
#           - {follow: [on]}
#           - {follow: [on], direction: in, class: UsageSummary}
#         reads:
#           role: one
#           member: one
#           conditional: one
#           reported: one
#           observed_days: one
#           exercised: many
#           inferred: many
#           personal: one
#           recommended: one
#           recommended_role: many
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.unused_by_insight

granted := {p | some r in input.needs.definition; some p in r.attrs.permission}

# The insight on this binding: this role, this member, held here, with or
# without a condition as the grant is.
mine := [i |
	some i in input.needs.insights
	i.attrs.role == input.item.attrs.role
	lower(i.attrs.member) == lower(input.item.attrs.member)
	flag(object.get(i.attrs, "conditional", null)) == flag(object.get(input.item.attrs, "conditional", null))
]

flag(x) if x == true

else := false

exercised := {p | some i in mine; some p in i.attrs.exercised}

inferred := {p | some i in mine; some p in i.attrs.inferred}

unused := {p | some p in granted; not exercised[p]; not inferred[p]}

unseen := {p | some p in granted; not exercised[p]; inferred[p]}

keep := sort({p | some p in granted; exercised[p]})

reported := min({i.attrs.reported | some i in mine; i.attrs.reported != null})

observed := min({i.attrs.observed_days | some i in mine; i.attrs.observed_days != null})

from := substring(time.format(time.add_date(time.parse_ns("2006-01-02", reported), 0, 0, 0 - observed)), 0, 10)

period := sprintf("from %v to %v", [from, reported]) if {
	reported
	observed
} else := "over the period IAM observed"

personal if {
	some i in mine
	i.attrs.personal == true
} else := false

recommended_roles := sort({r | some i in mine; some r in i.attrs.recommended_role})

recommended := i.attrs.recommended if {
	some i in mine
	i.attrs.recommended != null
} else := ""

decided if {
	count(mine) > 0
	count(granted) > 0
}

examples := array.slice(sort(unused), 0, 5)

more := sprintf(" and %v more", [count(unused) - 5]) if count(unused) > 5

else := ""

deviation contains d if {
	decided
	count(unused) > 0
	d := {
		"reason": sprintf(
			"%v used %v of the %v permissions %v grants on %v %v, by IAM's account of its use; unused: %v%v",
			[
				input.item.attrs.member, count(keep), count(granted), input.item.attrs.role,
				input.item.attrs.on, period, concat(", ", examples), more,
			],
		),
		"cites": ["role", "member", "on", "needs.definition", "needs.insights"],
		"level": "permission",
		"unused": count(unused),
		"personal": personal,
		"narrower": {
			"grant": input.item.attrs.role,
			"to": input.item.attrs.member,
			"on": input.item.attrs.on,
			"keep": keep,
			"keep_unseen": sort(unseen),
			"drop": count(unused),
			"recommended": recommended,
			"recommended_roles": recommended_roles,
		},
	}
}

undecided contains {"reason": "IAM has given no account of this binding's use (no policy insight; for a person or a group, one is read only with their use)"} if {
	count(mine) == 0
}

undecided contains {"reason": "the role's permissions are not known"} if {
	count(mine) > 0
	count(granted) == 0
}

undecided contains d if {
	decided
	count(unused) == 0
	count(unseen) > 0
	d := {"reason": sprintf("%v of the role's permissions were not used but IAM infers they are needed", [count(unseen)])}
}
