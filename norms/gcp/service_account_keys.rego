# METADATA
# title: Service accounts have no keys of their own
# description: >-
#   A key made for a service account is a long-lived secret that works
#   wherever it is copied. Workloads on Google Cloud can act as their
#   service account without one, and those elsewhere can use workload
#   identity federation. Disabled keys cannot be used and are not checked.
# custom:
#   nomos:
#     select: {class: Credential, type: gcp_service_account_key, where: {disabled: false}}
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "1.4"}
package nomos.norms.gcp.service_account_keys

# Every key read is user-managed: those Google manages are not read.
deviation contains d if {
	d := {"reason": sprintf("key %v was made for the account and can be used anywhere", [input.item.key]), "cites": ["disabled"]}
}
