# METADATA
# title: Everything that runs, holds data or holds code has an owner
# description: >-
#   A finding goes to the owner of the item it concerns. An item with no
#   owner of its own, and none on anything it is part of, has nobody to
#   answer for it.
# custom:
#   nomos:
#     select: {class: [Repository, Workload, Datastore, Host, Application, Artifact, Network]}
#     needs:
#       owner: {owner: true}
#     severity: medium
#     kind: unowned
#     persist: 0s
package nomos.norms.inventory.owned

deviation contains d if {
	input.needs.owner == null
	d := {"reason": "no owner, on the item or on anything it is part of", "cites": ["needs.owner"]}
}
