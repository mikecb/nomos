# METADATA
# title: Changes reach the default branch through a reviewed pull request
# description: >-
#   A change that one person can push alone has been seen by one person. A
#   pull request with at least one approval puts a second person on every
#   change.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       default_branch.requires_pull_request: one
#       default_branch.required_approvals: one
#     severity: medium
#     persist: 0s
package nomos.norms.github.branch_review

deviation contains d if {
	input.item.attrs["default_branch.requires_pull_request"] == false
	d := {"reason": "the default branch accepts direct pushes", "cites": ["default_branch.requires_pull_request"]}
}

deviation contains d if {
	input.item.attrs["default_branch.requires_pull_request"] == true
	input.item.attrs["default_branch.required_approvals"] < 1
	d := {
		"reason": "pull requests to the default branch need no approval",
		"cites": ["default_branch.required_approvals"],
	}
}
