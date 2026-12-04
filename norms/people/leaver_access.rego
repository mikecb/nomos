# METADATA
# title: Nobody who has left holds access
# description: >-
#   No one a directory marks as having left (not active) can reach the
#   repository, cloud account or application through a grant of access,
#   held directly or through the groups they are in, and the groups those
#   are in. Asked
#   as a path question, so that access held some other way, when it is
#   read, is found the same way. A group whose members nobody has read
#   leaves the result unknown. So does a holder no directory knows, who
#   may have left: a code host or a cloud does not say who works here.
# custom:
#   nomos:
#     select: {class: [Repository, Account, Application]}
#     paths:
#       leavers:
#         from: {class: Person, where: {active: false}}
#         to: item
#         along: ["member_of", "^grants_to", "on", "^inherits_from"]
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
