# METADATA
# title: A current person answers for every owner
# description: >-
#   An owner that is a team or an account answers through a person: the
#   team's lead, the account's holder. Something owned by a person who has
#   left, or by a team or account no person answers for, has an owner on
#   paper and nobody to act. Its findings go to a manager or to nobody.
# custom:
#   nomos:
#     select: {class: [Repository, Workload, Datastore, Host, Application, Artifact, Network]}
#     needs:
#       owner: {owner: true, person: true}
#     severity: medium
#     kind: unowned
#     persist: 0s
package nomos.norms.inventory.answered

deviation contains d if {
	owner := input.needs.owner
	owner != null
	owner.person == null
	d := {
		"reason": sprintf("owned by %s, which no person answers for", [owner.item.label]),
		"cites": ["needs.owner"],
	}
}

deviation contains d if {
	person := input.needs.owner.person
	person.active == false
	d := {
		"reason": sprintf("owned by %s, who has left", [person.label]),
		"cites": ["needs.owner"],
	}
}
