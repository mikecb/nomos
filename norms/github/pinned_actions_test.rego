package nomos.norms.github.pinned_actions_test

import data.nomos.norms.github.pinned_actions

test_conforms if {
	count(pinned_actions.deviation) == 0 with input as {"item": {"attrs": {"uses": ["actions/checkout@8f4b7f84864484a7bf31766abe9204da3cbe65b3", "./.github/actions/build"]}}}
}

test_deviates_once_for_each if {
	count(pinned_actions.deviation) == 2 with input as {"item": {"attrs": {"uses": ["actions/checkout@v7", "astral-sh/setup-uv@main"]}}}
}
