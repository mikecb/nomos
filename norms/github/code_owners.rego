# METADATA
# title: The repository names its owners
# description: >-
#   A CODEOWNERS file says who answers for which part of the code, and is
#   where ownership of a service usually starts.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       has_codeowners: one
#     severity: low
#     persist: 0s
package nomos.norms.github.code_owners

deviation contains d if {
	input.item.attrs.has_codeowners == false
	d := {"reason": "there is no CODEOWNERS file", "cites": ["has_codeowners"]}
}
