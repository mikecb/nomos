# METADATA
# title: Known-vulnerable dependencies raise an alert
# description: >-
#   Without alerts, a published vulnerability in a dependency is learnt of
#   by chance.
# custom:
#   nomos:
#     select: {class: Repository, type: github_repository, where: {archived: false}}
#     reads:
#       dependabot_alerts: one
#     severity: medium
#     persist: 0s
package nomos.norms.github.dependabot_alerts

deviation contains d if {
	input.item.attrs.dependabot_alerts == false
	d := {"reason": "alerts for vulnerable dependencies are off", "cites": ["dependabot_alerts"]}
}
