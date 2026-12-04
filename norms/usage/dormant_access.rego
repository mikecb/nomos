# METADATA
# title: Access held by a person is used
# description: >-
#   For each grant held by a person directly, on a cloud project or account,
#   an AWS account through Identity Center, or an Okta application, whether
#   the person has signed in to any directory read in the last 90 days, by
#   the directories' own account of their sign-ins. A person who has not
#   signed in at all cannot have used what the grant allows: the grant is
#   unused (DESIGN 6.8, level 1). Every directory that knows the person
#   counts: the latest sign-in in any of them. An account made within the
#   window is judged on the days it has existed. Where no directory's
#   account of the person's sign-ins was read, it is unknown. Sign-ins are a
#   person's use, so the finding is theirs: read by the owner of what the
#   grant is on, the person and audit, and never published.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       where: {member_type: [user, USER, User]}
#     reads:
#       on: one
#       grants_to: one
#       role: one
#       policy: one
#     needs:
#       holder:
#         follow: [grants_to]
#         reads: {name: one, verified_email: one}
#       sign_in:
#         steps:
#           - {follow: [grants_to]}
#           - {follow: [of], direction: in, class: UsageSummary}
#         reads: {source: one, reported: one, last_sign_in: one, account_created: one}
#     severity: medium
#     kind: excess
#     persist: 0s
package nomos.norms.usage.dormant_access

window_days := 90

summaries := [s | some s in input.needs.sign_in; s.attrs.source != null]

reported := max({s.attrs.reported | some s in summaries})

window_start := substring(time.format(time.add_date(time.parse_ns("2006-01-02", reported), 0, 0, 0 - window_days)), 0, 10)

last := max({s.attrs.last_sign_in | some s in summaries; s.attrs.last_sign_in != null})

# The account is as old as the oldest directory says.
created := min({s.attrs.account_created | some s in summaries; s.attrs.account_created != null})

sources := concat(", ", sort({s.attrs.source | some s in summaries}))

holder := h.attrs.name if {
	some h in input.needs.holder
	h.attrs.name != null
} else := h.attrs.verified_email if {
	some h in input.needs.holder
	h.attrs.verified_email != null
} else := input.item.attrs.grants_to

grant := input.item.attrs.role if input.item.attrs.role != null

else := input.item.attrs.policy if input.item.attrs.policy != null

else := "access"

# Signed in within the window, or made within it and so judged since.
recent if last >= window_start

young if created > window_start

dormant if {
	count(summaries) > 0
	last
	not recent
	not young
}

never if {
	count(summaries) > 0
	not last
	created
	not young
}

deviation contains d if {
	dormant
	d := {
		"reason": sprintf(
			"%v, who holds %v on %v, last signed in on %v, more than %v days before %v, by %v",
			[holder, grant, input.item.attrs.on, last, window_days, reported, sources],
		),
		"cites": ["on", "grants_to", "needs.holder", "needs.sign_in"],
		"level": "grant",
		"personal": true,
	}
}

deviation contains d if {
	never
	d := {
		"reason": sprintf(
			"%v, who holds %v on %v, has never signed in, by %v, and the account was made on %v",
			[holder, grant, input.item.attrs.on, sources, created],
		),
		"cites": ["on", "grants_to", "needs.holder", "needs.sign_in"],
		"level": "grant",
		"personal": true,
	}
}

undecided contains {"reason": "no directory's account of the holder's sign-ins has been read (it is read only with people's use)"} if {
	count(summaries) == 0
}

undecided contains {"reason": "the holder has never signed in, but when their account was made is not known"} if {
	count(summaries) > 0
	not last
	not created
}
