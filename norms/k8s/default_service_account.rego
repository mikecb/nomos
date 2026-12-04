# METADATA
# title: Workloads do not run as the default service account
# description: >-
#   Every namespace has a service account named default, and a workload that
#   names none runs as it. Whatever is granted to default is then granted to
#   every such workload in the namespace. A workload should run as a
#   service account of its own.
# custom:
#   nomos:
#     select:
#       class: Workload
#       type: [k8s_deployment, k8s_statefulset, k8s_daemonset, k8s_job, k8s_cronjob]
#     reads:
#       name: one
#       runs_as: one
#     needs:
#       account:
#         follow: [runs_as]
#         reads: {name: one}
#     severity: low
#     origin: cis
#     references:
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.1.5"}
package nomos.norms.k8s.default_service_account

deviation contains d if {
	some a in input.needs.account
	a.attrs.name == "default"
	d := {"reason": "runs as the namespace's default service account", "cites": ["runs_as", "needs.account"]}
}
