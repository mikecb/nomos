# METADATA
# title: Whoever has access has accepted what is required of them
# description: >-
#   For each grant of access (a repository's collaborator, a cloud role or
#   an Identity Center assignment), every person who holds it, directly or
#   through the groups they are in and the groups those are in, has accepted
#   every document Pallas requires of them, within fourteen days of its
#   being required. A group whose members nobody has read leaves it
#   unknown. Pallas decides who must accept what, from each document's
#   audience; this checks it where access is held, so that a sub-control such
#   as "everyone with access to this system has accepted the access policy"
#   is bound to grants of access, and a grant is a member of the system it
#   gives access to. A holder Nomos cannot match to a person by email is
#   unknown, not a pass.
# custom:
#   nomos:
#     select: {class: Entitlement}
#     needs:
#       required:
#         steps:
#           - follow: [grants_to]
#             class: Person
#             through: {class: Team, follow: [member_of], direction: in, depth: 6}
#             joins_on: [verified_email]
#           - {follow: [owned_by], direction: in, class: Acknowledgement}
#         reads: {met: one, document: one, required_version: one, required_since: one}
#     today: true
#     severity: medium
#     kind: unaccepted_by_holder
#     persist: 0s
package nomos.norms.people.access_accepted

grace_days := 14

day := ((24 * 60) * 60) * 1000000000

deviation contains d if {
	some a in input.needs.required
	a.attrs.met == false
	waited := (time.parse_ns("2006-01-02", input.today) - time.parse_ns("2006-01-02", a.attrs.required_since)) / day
	waited >= grace_days
	d := {
		"reason": sprintf("held by someone who has not accepted version %v of %v, %v days after it was required", [a.attrs.required_version, a.attrs.document, waited]),
		"cites": ["needs.required"],
	}
}
