package nomos.norms.k8s_test

import data.nomos.norms.k8s.cluster_admin
import data.nomos.norms.k8s.default_service_account
import data.nomos.norms.k8s.host_namespaces
import data.nomos.norms.k8s.privileged
import data.nomos.norms.k8s.role_wildcards

test_cluster_admin_bound_to_someone if {
	some d in cluster_admin.deviation with input as {"item": {"attrs": {"member": "User:ana@x.org", "binding": "ana-admin"}}}
	d.reason == "User:ana@x.org is bound to cluster-admin by ana-admin"
	count(cluster_admin.deviation) == 0 with input as {"item": {"attrs": {"member": "Group:system:masters", "binding": "cluster-admin"}}}
}

test_wildcards_in_our_roles_only if {
	r := {"item": {"attrs": {"name": "deployer", "allows": ["get /pods", "* apps/deployments", "list apps/*"]}}}
	some d in role_wildcards.deviation with input as r
	d.reason == "deployer allows by wildcard: * apps/deployments, list apps/*"
	count(role_wildcards.deviation) == 0 with input as {"item": {"attrs": {"name": "system:controller:x", "allows": ["* */*"]}}}
	count(role_wildcards.deviation) == 0 with input as {"item": {"attrs": {"name": "reader", "allows": ["get /pods"]}}}
}

test_the_default_service_account if {
	count(default_service_account.deviation) == 1 with input as {"item": {"attrs": {}}, "needs": {"account": [{"attrs": {"name": "default"}}]}}
	count(default_service_account.deviation) == 0 with input as {"item": {"attrs": {}}, "needs": {"account": [{"attrs": {"name": "web"}}]}}
}

test_privileged_and_host_namespaces if {
	count(privileged.deviation) == 1 with input as {"item": {"attrs": {"privileged": true}}}
	count(privileged.deviation) == 0 with input as {"item": {"attrs": {"privileged": false}}}
	reasons := {d.reason | some d in host_namespaces.deviation} with input as {"item": {"attrs": {"host_pid": true, "host_ipc": false, "host_network": true}}}
	reasons == {"shares the node's process ID namespace", "shares the node's network namespace"}
}
