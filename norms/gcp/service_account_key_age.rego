# METADATA
# title: Service account keys are replaced within ninety days
# description: >-
#   Where a service account key is kept, replacing it bounds how long a
#   leaked copy is useful. Disabled keys cannot be used and are not checked.
# custom:
#   nomos:
#     select: {class: Credential, type: gcp_service_account_key, where: {disabled: false}}
#     reads:
#       created: one
#     today: true
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "1.7"}
package nomos.norms.gcp.service_account_key_age

max_days := 90

day := ((24 * 60) * 60) * 1000000000

deviation contains d if {
	age := (time.parse_ns("2006-01-02", input.today) - time.parse_ns("2006-01-02", input.item.attrs.created)) / day
	age > max_days
	d := {"reason": sprintf("made %v days ago, more than %v", [age, max_days]), "cites": ["created"]}
}
