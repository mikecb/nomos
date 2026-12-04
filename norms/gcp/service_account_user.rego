# METADATA
# title: Nobody may act as every service account in the project
# description: >-
#   Service Account User and Service Account Token Creator, granted on the
#   project, let the holder act as any service account in it, with every
#   role those accounts hold. Granted on one service account, they reach
#   only that one.
# custom:
#   nomos:
#     select: {class: Entitlement, type: gcp_project_role}
#     reads:
#       role: one
#       member: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "1.6"}
package nomos.norms.gcp.service_account_user

project_wide := {"roles/iam.serviceAccountUser", "roles/iam.serviceAccountTokenCreator"}

deviation contains d if {
	input.item.attrs.role in project_wide
	d := {"reason": sprintf("%v holds %v on the whole project", [input.item.attrs.member, input.item.attrs.role]), "cites": ["role"]}
}
