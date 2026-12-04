# METADATA
# title: cluster-admin is bound only where it is needed
# description: >-
#   cluster-admin allows everything on every resource in the cluster. A
#   binding of it to anyone but the system:masters group, which the cluster
#   makes for itself, is a finding to be justified or removed.
# custom:
#   nomos:
#     select:
#       class: Entitlement
#       type: [k8s_cluster_role_binding, k8s_role_binding]
#       where: {role: cluster-admin}
#     reads:
#       member: one
#       binding: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.1.1"}
package nomos.norms.k8s.cluster_admin

deviation contains d if {
	input.item.attrs.member != "Group:system:masters"
	d := {
		"reason": sprintf("%v is bound to cluster-admin by %v", [input.item.attrs.member, input.item.attrs.binding]),
		"cites": ["member", "binding"],
	}
}
