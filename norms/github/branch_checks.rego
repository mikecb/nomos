# METADATA
# title: The default branch requires status checks to pass
# description: >-
#   Tests that run but cannot stop a merge are advice. Required checks
#   make the build's verdict binding.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       default_branch.requires_status_checks: one
#     severity: medium
#     persist: 0s
package nomos.norms.github.branch_checks

deviation contains d if {
	input.item.attrs["default_branch.requires_status_checks"] == false
	d := {"reason": "nothing has to pass before a change is merged to the default branch", "cites": ["default_branch.requires_status_checks"]}
}
