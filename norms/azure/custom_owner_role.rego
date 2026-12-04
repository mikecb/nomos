# METADATA
# title: No custom role may do everything in a subscription
# description: >-
#   A custom role with every action, assignable to the subscription, is an
#   Owner by another name, which reviews of who holds Owner do not find.
#   Owner is better held as the built-in role, where it is seen.
# custom:
#   nomos:
#     select: {class: Role, type: azure_custom_role}
#     reads:
#       actions: many
#       assignable_scopes: many
#     severity: medium
#     origin: cis
#     references:
#       - {benchmark: CIS Microsoft Azure Foundations Benchmark, version: 3.0.0, recommendation: "2.23"}
package nomos.norms.azure.custom_owner_role

# The whole of a subscription, or more: the root, or a management group.
wide(scope) if scope == "/"

wide(scope) if regex.match(`^/subscriptions/[^/]+/?$`, scope)

wide(scope) if startswith(scope, "/providers/Microsoft.Management/managementGroups/")

deviation contains d if {
	"*" in input.item.attrs.actions
	some scope in input.item.attrs.assignable_scopes
	wide(scope)
	d := {"reason": sprintf("every action, assignable at %v", [scope]), "cites": ["actions", "assignable_scopes"]}
}
