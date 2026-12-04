# METADATA
# title: Workloads do not run privileged containers
# description: >-
#   A privileged container has every capability of the node it runs on. The
#   benchmark asks that the cluster not admit them; this checks the workloads
#   the cluster runs, whatever admitted them.
# custom:
#   nomos:
#     select:
#       class: Workload
#       type: [k8s_deployment, k8s_statefulset, k8s_daemonset, k8s_job, k8s_cronjob]
#     reads:
#       privileged: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.2.2"}
package nomos.norms.k8s.privileged

deviation contains d if {
	input.item.attrs.privileged == true
	d := {"reason": "runs a privileged container", "cites": ["privileged"]}
}
