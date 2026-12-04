# METADATA
# title: Storage account network rules deny by default
# description: >-
#   With the default action Allow, any network may reach the account, and
#   the rules that name networks add nothing. Deny makes them a list of the
#   only networks allowed.
# custom:
#   nomos:
#     select: {class: Datastore, type: azure_storage_account}
#     reads:
#       default_action: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "4.7"}
package nomos.norms.azure.storage_default_deny

deviation contains d if {
	input.item.attrs.default_action != "Deny"
	d := {"reason": "any network may reach it", "cites": ["default_action"]}
}
