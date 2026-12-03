# METADATA
# title: Active access keys are replaced within ninety days
# description: >-
#   A long-lived key keeps working wherever it was copied. Replacing keys
#   bounds how long a leaked one is useful. Inactive keys cannot be used and
#   are not checked.
# custom:
#   nomos:
#     select: {class: Credential, type: aws_access_key, where: {status: Active}}
#     reads:
#       created: one
#     today: true
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.14"}
package nomos.norms.aws.access_key_age

max_days := 90

day := ((24 * 60) * 60) * 1000000000

deviation contains d if {
	age := (time.parse_ns("2006-01-02", input.today) - time.parse_ns("2006-01-02", input.item.attrs.created)) / day
	age > max_days
	d := {"reason": sprintf("made %v days ago, more than %v", [age, max_days]), "cites": ["created"]}
}
