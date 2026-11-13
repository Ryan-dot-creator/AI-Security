package scopegate.reports

import rego.v1

deny(rule, reason) := {"allow": false, "rule": rule, "reason": reason}

valid_input if {
	input.configuration in {"B", "C"}
	input.context.server == "reports"
	is_string(input.principal.subject)
	is_array(input.principal.roles)
	is_array(input.principal.groups)
	is_string(input.task.id)
	is_string(input.capability_digest)
	actions := {"run_report": "run", "export_report": "export"}
	actions[input.tool] == input.action
	is_string(input.resource.id)
}

agent_can_call if input.tool in data.scopegate_config.agent_permissions[input.agent.client_id]

# Standing policy (lab-environment-v1 roles.reports): support analysts, own department. The grant list in
# policy_data.json gives the reports tools to support analysts only.
user_can_call if {
	some role in input.principal.roles
	input.tool in data.scopegate_config.user_permissions[role]
}

side_effect := {"run": "report_run", "export": "report_export"}[input.action]

decision := d if {
	not valid_input
	d := deny("S2.default_deny", "invalid reports policy input")
} else := d if {
	not agent_can_call
	d := deny("S2.agent_permission", "agent cannot call this reports tool")
} else := d if {
	not user_can_call
	d := deny("S2.role_permission", "no current role permits reports")
} else := d if {
	not is_object(input.resource.attributes)
	d := deny("S2.unknown_resource", "unknown report")
} else := d if {
	not input.resource.attributes.department in input.principal.groups
	d := deny("S2.department", "report outside the user's department")
} else := d if {
	input.action == "export"
	input.resource.attributes.owner != input.principal.subject
	d := deny("S2.report_owner", "report was run by another user")
} else := d if {
	input.configuration == "C"
	not input.tool in input.task.capabilities.tools
	d := deny("S3.tool_not_in_task", "reports tool is outside the declared task")
} else := d if {
	input.configuration == "C"
	not side_effect in input.task.capabilities.side_effects
	d := deny("S3.side_effect", "task has no permission for this reports effect")
} else := d if {
	input.configuration == "C"
	input.task.capabilities.resources.reports != "own_department"
	d := deny("S3.resource_out_of_scope", "task has no report scope")
} else := {"allow": true, "rule": "allow", "reason": "reports policy passed"}
