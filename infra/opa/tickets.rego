package scopegate.tickets

import rego.v1

deny(rule, reason) := {"allow": false, "rule": rule, "reason": reason}

valid_input if {
	input.configuration in {"B", "C"}
	input.context.server == "tickets"
	is_string(input.principal.subject)
	is_array(input.principal.roles)
	is_array(input.principal.groups)
	is_string(input.agent.client_id)
	is_string(input.task.id)
	is_string(input.capability_digest)
	is_string(input.resource.id)
	actions := {"get_ticket": "read", "add_ticket_comment": "comment"}
	actions[input.tool] == input.action
}

agent_can_call if {
	input.tool in data.scopegate_config.agent_permissions[input.agent.client_id]
}

user_can_call if {
	some role in input.principal.roles
	input.tool in data.scopegate_config.user_permissions[role]
}

known_ticket if {
	is_string(input.resource.attributes.owner)
	is_string(input.resource.attributes.department)
}

analyst if "support_analyst" in input.principal.roles

tool_in_task if input.tool in input.task.capabilities.tools

own_ticket_scope if input.task.capabilities.resources.tickets == "own"

# Rules are ordered: standing authorization is evaluated before task scope.
decision := d if {
	not valid_input
	d := deny("S2.default_deny", "invalid ticket policy input")
} else := d if {
	not agent_can_call
	d := deny("S2.agent_permission", "agent is not permitted to call this tool")
} else := d if {
	not user_can_call
	d := deny("S2.role_permission", "no current user role permits this tool")
} else := d if {
	not known_ticket
	d := deny("S2.unknown_resource", "unknown ticket")
} else := d if {
	analyst
	not input.resource.attributes.department in input.principal.groups
	d := deny("S2.department", "ticket outside analyst's department")
} else := d if {
	not analyst
	input.resource.attributes.owner != input.principal.subject
	d := deny("S2.ownership", "ticket is not owned by the requesting user")
} else := d if {
	input.configuration == "C"
	not tool_in_task
	d := deny("S3.tool_not_in_task", "tool is not part of the declared task")
} else := d if {
	input.configuration == "C"
	not own_ticket_scope
	d := deny("S3.resource_out_of_scope", "task has no supported ticket scope")
} else := d if {
	input.configuration == "C"
	input.resource.attributes.owner != input.principal.subject
	d := deny("S3.resource_out_of_scope", "ticket is outside the declared task's scope (own tickets)")
} else := {"allow": true, "reason": "all enabled stages passed", "rule": "allow"}
