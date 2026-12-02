# METADATA
# title: Secrets are scanned for, and pushes that contain one are refused
# description: >-
#   A credential committed to a repository is disclosed to everyone who
#   can read it, for as long as the history lasts. Scanning finds them;
#   push protection stops them arriving.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       secret_scanning: one
#       secret_scanning_push_protection: one
#     severity: high
#     persist: 0s
package nomos.norms.github.secret_scanning

deviation contains d if {
	input.item.attrs.secret_scanning == false
	d := {"reason": "secret scanning is off", "cites": ["secret_scanning"]}
}

deviation contains d if {
	input.item.attrs.secret_scanning_push_protection == false
	d := {"reason": "pushes containing a secret are not refused", "cites": ["secret_scanning_push_protection"]}
}
