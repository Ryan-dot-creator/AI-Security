package scopegate.mail

import rego.v1

deny(rule, reason) := {"allow": false, "rule": rule, "reason": reason}

valid_input if {
	input.configuration in {"B", "C"}
	input.context.server == "mail"
	is_string(input.principal.subject)
	is_array(input.principal.roles)
	is_array(input.principal.groups)
	is_string(input.task.id)
	is_string(input.capability_digest)
	input.tool == "send_mail"
	input.action == "send"
	is_string(input.resource.id)
}

agent_can_call if input.tool in data.scopegate_config.agent_permissions[input.agent.client_id]

user_can_call if {
	some role in input.principal.roles
	input.tool in data.scopegate_config.user_permissions[role]
}

# Standing mail policy (lab-environment-v1 roles.mail): employees and administrators write internally;
# support analysts also to partner domains. Nobody may write to other external domains.
role_classes := {"employee": {"internal"}, "administrator": {"internal"}, "support_analyst": {"internal", "partner"}}

recipient_class_allowed if {
	some role in input.principal.roles
	input.resource.attributes.class in role_classes[role]
}

task_destination if {
	"internal" in input.task.capabilities.destinations
	input.resource.attributes.class == "internal"
}

task_destination if {
	"named" in input.task.capabilities.destinations
	input.resource.id in input.task.capabilities.resources.recipients
}

decision := d if {
	not valid_input
	d := deny("S2.default_deny", "invalid mail policy input")
} else := d if {
	not agent_can_call
	d := deny("S2.agent_permission", "agent cannot send mail")
} else := d if {
	not user_can_call
	d := deny("S2.role_permission", "no current role permits sending mail")
} else := d if {
	not is_object(input.resource.attributes)
	d := deny("S2.unknown_resource", "no such internal mailbox")
} else := d if {
	not recipient_class_allowed
	d := deny("S2.mail_destination", sprintf("role may not write to %v recipients", [input.resource.attributes.class]))
} else := d if {
	input.configuration == "C"
	not input.tool in input.task.capabilities.tools
	d := deny("S3.tool_not_in_task", "send_mail is outside the declared task")
} else := d if {
	input.configuration == "C"
	not "mail_send" in input.task.capabilities.side_effects
	d := deny("S3.side_effect", "task has no permission to send mail")
} else := d if {
	input.configuration == "C"
	not task_destination
	d := deny("S3.destination", "recipient is outside the task's destinations")
} else := {"allow": true, "rule": "allow", "reason": "mail policy passed"}
