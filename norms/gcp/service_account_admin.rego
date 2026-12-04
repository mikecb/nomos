# METADATA
# title: Service accounts hold no administrative role on the project
# description: >-
#   A service account is used by code, and code is what an attacker gets
#   first. Owner, Editor, or any role whose name says it administers
#   something, held by a service account, makes one compromised workload
#   an administrator of the project.
# custom:
#   nomos:
#     select: {class: Entitlement, type: gcp_project_role, where: {member_type: serviceAccount}}
#     reads:
#       role: one
#       member: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Google Cloud Platform Foundation Benchmark, version: 3.0.0, recommendation: "1.5"}
package nomos.norms.gcp.service_account_admin

administers(role) if role in {"roles/owner", "roles/editor"}

administers(role) if endswith(lower(role), "admin")

deviation contains d if {
	administers(input.item.attrs.role)
	d := {"reason": sprintf("%v holds %v", [input.item.attrs.member, input.item.attrs.role]), "cites": ["role"]}
}
