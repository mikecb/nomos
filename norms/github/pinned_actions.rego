# METADATA
# title: Workflows name the actions they use by commit
# description: >-
#   A tag or branch on someone else's action can be moved to different
#   code at any time, and that code runs with the workflow's token. A full
#   commit hash cannot be moved.
# custom:
#   nomos:
#     select: {class: Workload, type: github_workflow, where: {state: active}}
#     reads:
#       uses: many
#     severity: medium
#     persist: 0s
package nomos.norms.github.pinned_actions

deviation contains d if {
	some used in input.item.attrs.uses
	not startswith(used, "./")
	not regex.match(`@[0-9a-f]{40}$`, used)
	not regex.match(`^docker://.+@sha256:[0-9a-f]{64}$`, used)
	d := {"reason": sprintf("%s is not pinned to a commit", [used]), "cites": ["uses"]}
}
