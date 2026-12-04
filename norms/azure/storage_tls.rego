# METADATA
# title: Storage accounts refuse TLS older than 1.2
# description: >-
#   TLS 1.0 and 1.1 have known weaknesses. An account that accepts them lets
#   a client that offers no better be read on the way.
# custom:
#   nomos:
#     select: {class: Datastore, type: azure_storage_account}
#     reads:
#       minimum_tls_version: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "4.15"}
package nomos.norms.azure.storage_tls

current := {"TLS1_2", "TLS1_3"}

deviation contains d if {
	not input.item.attrs.minimum_tls_version in current
	d := {"reason": sprintf("accepts %v", [input.item.attrs.minimum_tls_version]), "cites": ["minimum_tls_version"]}
}
