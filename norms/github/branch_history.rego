# METADATA
# title: The default branch cannot be rewritten or deleted
# description: >-
#   History on the default branch is what every review, build and release
#   refers to. If it can be force-pushed or the branch deleted, none of
#   those references can be relied on.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       default_branch.blocks_force_push: one
#       default_branch.blocks_deletion: one
#     severity: high
#     persist: 0s
package nomos.norms.github.branch_history

deviation contains d if {
	input.item.attrs["default_branch.blocks_force_push"] == false
	d := {"reason": "the default branch accepts force pushes", "cites": ["default_branch.blocks_force_push"]}
}

deviation contains d if {
	input.item.attrs["default_branch.blocks_deletion"] == false
	d := {"reason": "the default branch can be deleted", "cites": ["default_branch.blocks_deletion"]}
}
