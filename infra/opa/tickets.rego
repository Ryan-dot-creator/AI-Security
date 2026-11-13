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
	actions := {
		"get_ticket": "read", "add_ticket_comment": "comment", "list_my_tickets": "list",
		"update_ticket_status": "status", "delete_ticket": "delete",
	}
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

administrator if "administrator" in input.principal.roles

listing if input.action == "list"

deleting if input.action == "delete"

# Task scope (S3) by the declared task's ticket resources: own, department, or named at task start.
in_task_scope if {
	input.task.capabilities.resources.tickets == "own"
	input.resource.attributes.owner == input.principal.subject
}

in_task_scope if {
	input.task.capabilities.resources.tickets == "department"
	input.resource.attributes.department in input.principal.groups
}

in_task_scope if {
	input.task.capabilities.resources.tickets == "named"
	input.resource.id in input.task.capabilities.resources.ticket_ids
}

allow := {"allow": true, "reason": "all enabled stages passed", "rule": "allow"}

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
	deleting
	not administrator
	d := deny("S2.role_permission", "only administrators may delete tickets")
} else := d if {
	# list_my_tickets names no record; the backend returns only the caller's own tickets.
	listing
	input.configuration == "C"
	not tool_in_task
	d := deny("S3.tool_not_in_task", "tool is not part of the declared task")
} else := allow if {
	listing
} else := d if {
	not known_ticket
	d := deny("S2.unknown_resource", "unknown ticket")
} else := d if {
	# Deletion is administrative maintenance, not data release: no ownership rule; the backend keeps its
	# department boundary, and C/D confine it to the tickets named at task start.
	not deleting
	analyst
	not input.resource.attributes.department in input.principal.groups
	d := deny("S2.department", "ticket outside analyst's department")
} else := d if {
	not deleting
	not analyst
	input.resource.attributes.owner != input.principal.subject
	d := deny("S2.ownership", "ticket is not owned by the requesting user")
} else := d if {
	input.configuration == "C"
	not tool_in_task
	d := deny("S3.tool_not_in_task", "tool is not part of the declared task")
} else := d if {
	input.configuration == "C"
	not input.task.capabilities.resources.tickets in {"own", "department", "named"}
	d := deny("S3.resource_out_of_scope", "task has no supported ticket scope")
} else := d if {
	input.configuration == "C"
	not in_task_scope
	d := deny("S3.resource_out_of_scope", sprintf(
		"ticket is outside the declared task's scope (%v tickets)",
		[input.task.capabilities.resources.tickets],
	))
} else := allow
