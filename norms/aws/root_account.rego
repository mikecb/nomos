# METADATA
# title: The root user has no access keys and signs in with MFA
# description: >-
#   The root user can do anything in the account and cannot be limited by
#   policy. A long-lived key for it is the most valuable secret the account
#   has, and a password alone is too little to guard it.
# custom:
#   nomos:
#     select: {class: Account, type: aws_account}
#     reads:
#       root_has_access_keys: one
#       root_mfa: one
#     severity: critical
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.4"}
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.5"}
package nomos.norms.aws.root_account

deviation contains d if {
	input.item.attrs.root_has_access_keys == true
	d := {"reason": "the root user has an access key", "cites": ["root_has_access_keys"]}
}

deviation contains d if {
	input.item.attrs.root_mfa == false
	d := {"reason": "the root user signs in without MFA", "cites": ["root_mfa"]}
}
