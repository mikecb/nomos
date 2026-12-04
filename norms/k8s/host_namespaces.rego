# METADATA
# title: Workloads do not share the node's process, IPC or network namespace
# description: >-
#   A pod that shares the node's process ID, IPC or network namespace can
#   see, signal or listen in on what else runs on the node. The benchmark
#   asks that the cluster not admit them; this checks the workloads the
#   cluster runs, whatever admitted them.
# custom:
#   nomos:
#     select:
#       class: Workload
#       type: [k8s_deployment, k8s_statefulset, k8s_daemonset, k8s_job, k8s_cronjob]
#     reads:
#       host_pid: one
#       host_ipc: one
#       host_network: one
#     severity: high
#     origin: cis
#     references:
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.2.3"}
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.2.4"}
#       - {benchmark: CIS Kubernetes Benchmark, version: 1.9.0, recommendation: "5.2.5"}
package nomos.norms.k8s.host_namespaces

shared := {"process ID": "host_pid", "IPC": "host_ipc", "network": "host_network"}

deviation contains d if {
	some what, pred in shared
	input.item.attrs[pred] == true
	d := {"reason": sprintf("shares the node's %v namespace", [what]), "cites": [pred]}
}
