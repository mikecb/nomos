# METADATA
# title: The workflow token is read-only unless a workflow asks for more
# description: >-
#   Every workflow run is handed a token. If it can write by default, any
#   step of any workflow, including a third party's action, can change the
#   repository.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       actions.default_workflow_permissions: one
#       actions.can_approve_pull_requests: one
#     severity: medium
#     persist: 0s
package nomos.norms.github.workflow_token

deviation contains d if {
	input.item.attrs["actions.default_workflow_permissions"] == "write"
	d := {
		"reason": "the workflow token can write by default",
		"cites": ["actions.default_workflow_permissions"],
	}
}

deviation contains d if {
	input.item.attrs["actions.can_approve_pull_requests"] == true
	d := {
		"reason": "workflows can approve pull requests",
		"cites": ["actions.can_approve_pull_requests"],
	}
}
