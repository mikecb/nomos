# METADATA
# title: IAM passwords are long and not reused
# description: >-
#   The account's password policy asks for passwords of at least fourteen
#   characters and refuses any of the last twenty-four. With no policy at
#   all, IAM's own default asks for neither.
# custom:
#   nomos:
#     select: {class: Account, type: aws_account}
#     reads:
#       password_policy: one
#       password_minimum_length: one
#       password_reuse_prevention: one
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.8"}
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.9"}
package nomos.norms.aws.password_policy

minimum_length := 14

remembered := 24

deviation contains d if {
	input.item.attrs.password_policy == false
	d := {"reason": "the account has no password policy", "cites": ["password_policy"]}
}

deviation contains d if {
	input.item.attrs.password_policy == true
	input.item.attrs.password_minimum_length < minimum_length
	d := {
		"reason": sprintf("passwords may be %v characters, fewer than %v", [input.item.attrs.password_minimum_length, minimum_length]),
		"cites": ["password_policy", "password_minimum_length"],
	}
}

deviation contains d if {
	input.item.attrs.password_policy == true
	input.item.attrs.password_reuse_prevention < remembered
	d := {
		"reason": sprintf("only the last %v passwords are refused, fewer than %v", [input.item.attrs.password_reuse_prevention, remembered]),
		"cites": ["password_policy", "password_reuse_prevention"],
	}
}
