# METADATA
# title: Everything that runs, holds data or holds code belongs to a system
# description: >-
#   A system is the unit that controls are expected of and risks are held
#   against. An item in no confirmed system is outside both.
# custom:
#   nomos:
#     select: {class: [Repository, Workload, Datastore, Host, Application, Artifact, Network]}
#     needs:
#       systems: {systems: true}
#     severity: low
#     kind: unplaced
#     persist: 0s
package nomos.norms.inventory.placed

deviation contains d if {
	count(input.needs.systems) == 0
	d := {"reason": "in no confirmed system", "cites": ["needs.systems"]}
}
