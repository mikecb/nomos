# METADATA
# title: Storage accounts accept only HTTPS
# description: >-
#   A storage account that accepts plain HTTP lets its data and the keys or
#   tokens that reach it cross the network readable.
# custom:
#   nomos:
#     select: {class: Datastore, type: azure_storage_account}
#     reads:
#       https_only: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "4.1"}
package nomos.norms.azure.storage_https

deviation contains d if {
	input.item.attrs.https_only == false
	d := {"reason": "accepts plain HTTP", "cites": ["https_only"]}
}
