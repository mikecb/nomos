# METADATA
# title: Roles name what they allow, not everything
# description: >-
#   A Role or ClusterRole whose rules allow every verb, every resource or
#   every API group (*) grants what is added to the cluster later as well as
#   what is there now. The cluster's own roles (system:) and cluster-admin,
#   which has a norm of its own, are left out.
# custom:
#   nomos:
#     select:
#       class: Role
#       type: [k8s_cluster_role, k8s_role]
#     reads:
#       name: one
#       allows: many
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.1.3"}
package nomos.norms.k8s.role_wildcards

ours if {
	not startswith(input.item.attrs.name, "system:")
	input.item.attrs.name != "cluster-admin"
}

wild := sort({a |
	some a in input.item.attrs.allows
	contains(a, "*")
})

deviation contains d if {
	ours
	count(wild) > 0
	d := {
		"reason": sprintf("%v allows by wildcard: %v", [input.item.attrs.name, concat(", ", wild)]),
		"cites": ["name", "allows"],
	}
}
