# METADATA
# title: Nobody who has left holds access
# description: >-
#   No one a directory marks as having left (not active) can reach the
#   repository or cloud project through a grant of access. Asked as a path
#   question, so that access held some other way, when it is read, is found
#   the same way. A holder no directory knows may have left, so they leave
#   the result unknown, not a pass: a code host or a cloud does not say who
#   works here.
# custom:
#   nomos:
#     select: {class: [Repository, Account]}
#     paths:
#       leavers:
#         from: {class: Person, where: {active: false}}
#         to: item
#         along: ["^grants_to", "on"]
#     severity: high
#     kind: leaver_access
package nomos.norms.people.leaver_access

deviation contains d if {
	some p in input.paths.leavers
	d := {
		"reason": sprintf("%v has left and can still reach it: %v", [p.far.label, concat(" -> ", p.items)]),
		"cites": ["paths.leavers"],
	}
}
