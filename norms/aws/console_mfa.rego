# METADATA
# title: IAM users who sign in to the console have MFA
# description: >-
#   An IAM user with a console password and no MFA device is one leaked
#   password away from someone else using the account as them.
# custom:
#   nomos:
#     select: {class: Account, type: aws_iam_user, where: {console_access: true}}
#     reads:
#       mfa_devices: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Amazon Web Services Foundations Benchmark, version: 3.0.0, recommendation: "1.10"}
package nomos.norms.aws.console_mfa

deviation contains d if {
	input.item.attrs.mfa_devices == 0
	d := {"reason": "signs in to the console with a password alone", "cites": ["mfa_devices"]}
}
