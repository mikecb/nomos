package nomos.norms.gcp.service_account_admin_test

import data.nomos.norms.gcp.service_account_admin

grant(role) := {"item": {"attrs": {"role": role, "member": "serviceAccount:a@p.iam.gserviceaccount.com"}}}

test_editor if {
	count(service_account_admin.deviation) == 1 with input as grant("roles/editor")
}

test_an_admin_role if {
	count(service_account_admin.deviation) == 1 with input as grant("roles/storage.Admin")
	count(service_account_admin.deviation) == 1 with input as grant("roles/iam.securityAdmin")
}

test_a_viewer if {
	count(service_account_admin.deviation) == 0 with input as grant("roles/storage.objectViewer")
}
