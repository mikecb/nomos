package nomos.norms.azure.custom_owner_role_test

import data.nomos.norms.azure.custom_owner_role

role(actions, scopes) := {"item": {"attrs": {"actions": actions, "assignable_scopes": scopes}}}

test_everything_on_a_subscription if {
	count(custom_owner_role.deviation) == 1 with input as role(["*"], ["/subscriptions/s1"])
}

test_everything_on_one_resource_group if {
	count(custom_owner_role.deviation) == 0 with input as role(["*"], ["/subscriptions/s1/resourceGroups/rg"])
}

test_some_actions if {
	count(custom_owner_role.deviation) == 0 with input as role(["Microsoft.Storage/*/read"], ["/"])
}
