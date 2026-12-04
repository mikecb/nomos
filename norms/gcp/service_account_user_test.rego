package nomos.norms.gcp.service_account_user_test

import data.nomos.norms.gcp.service_account_user

test_project_wide if {
	count(service_account_user.deviation) == 1 with input as {"item": {"attrs": {"role": "roles/iam.serviceAccountTokenCreator", "member": "user:ana@example.org"}}}
}

test_another_role if {
	count(service_account_user.deviation) == 0 with input as {"item": {"attrs": {"role": "roles/viewer", "member": "user:ana@example.org"}}}
}
