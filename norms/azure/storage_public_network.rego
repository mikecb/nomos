# METADATA
# title: Storage accounts are not reachable from the public internet
# description: >-
#   With public network access disabled, the account is reached only
#   through private endpoints, and a leaked key or token is no use from
#   anywhere else.
# custom:
#   nomos:
#     select: {class: Datastore, type: azure_storage_account}
#     reads:
#       public_network_access: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "4.6"}
package nomos.norms.azure.storage_public_network

deviation contains d if {
	input.item.attrs.public_network_access != "Disabled"
	d := {"reason": sprintf("public network access is %v", [input.item.attrs.public_network_access]), "cites": ["public_network_access"]}
}
