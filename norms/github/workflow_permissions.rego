# METADATA
# title: Workflows state the permissions they need
# description: >-
#   A workflow that does not state its permissions takes the repository's
#   default, whatever that is and whatever it becomes.
# custom:
#   nomos:
#     select: {class: Workload, type: github_workflow, where: {state: active}}
#     reads:
#       declares_permissions: one
#     severity: low
#     persist: 0s
package nomos.norms.github.workflow_permissions

deviation contains d if {
	input.item.attrs.declares_permissions == false
	d := {"reason": "the workflow does not declare its permissions", "cites": ["declares_permissions"]}
}
