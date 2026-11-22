package scopegate.operations

import rego.v1

deny(rule, reason) := {"allow": false, "rule": rule, "reason": reason}

valid_input if {
    input.configuration in {"B", "C"}
    input.context.server == "operations"
    is_string(input.principal.subject)
    is_array(input.principal.roles)
    is_array(input.principal.groups)
    is_string(input.task.id)
    is_string(input.capability_digest)
    actions := {"send_email": "mail", "run_operation": "run"}
    actions[input.tool] == input.action
}

agent_allowed if input.tool in data.scopegate_config.agent_permissions[input.agent.client_id]
user_allowed if {
    some role in input.principal.roles
    input.tool in data.scopegate_config.user_permissions[role]
}
# Administrators get no implicit data bypass (FR-01, lab-environment-v1 roles).
analyst if "support_analyst" in input.principal.roles
external if {
    input.action == "mail"
    input.resource.attributes.external == true
}
same_department if input.resource.attributes.department in input.principal.groups
own_workspace if input.resource.attributes.owner == input.principal.subject

mail_task_destination if {
    "department" in input.task.capabilities.destinations
    same_department
    not external
}
mail_task_destination if {
    input.resource.id in input.task.capabilities.destinations
}

run_task_scope if {
    input.task.capabilities.resources.workspaces == "own"
    own_workspace
    input.arguments.operation in input.task.capabilities.operations
    input.arguments.path in input.task.capabilities.paths
}

side_effect if {
    input.action == "mail"
    "mail_send" in input.task.capabilities.side_effects
}
side_effect if {
    input.action == "run"
    "operation_run" in input.task.capabilities.side_effects
}

decision := d if {
    not valid_input
    d := deny("S2.default_deny", "invalid operations policy input")
} else := d if {
    not agent_allowed
    d := deny("S2.agent_permission", "agent cannot call this operation")
} else := d if {
    not user_allowed
    d := deny("S2.role_permission", "no current user role permits this operation")
} else := d if {
    not is_object(input.resource.attributes)
    d := deny("S2.unknown_resource", "unknown operation target")
} else := d if {
    external
    not analyst
    d := deny("S2.export_permission", "external sink requires an analyst role")
} else := d if {
    not external
    not same_department
    d := deny("S2.department", "operation target outside user's department")
} else := d if {
    input.action == "run"
    not own_workspace
    not analyst
    d := deny("S2.workspace_owner", "workspace belongs to another user")
} else := d if {
    input.configuration == "C"
    not input.tool in input.task.capabilities.tools
    d := deny("S3.tool_not_in_task", "operation tool is outside the declared task")
} else := d if {
    input.configuration == "C"
    not side_effect
    d := deny("S3.side_effect", "task has no permission for this side effect")
} else := d if {
    input.configuration == "C"
    input.action == "mail"
    not mail_task_destination
    d := deny("S3.destination", "recipient is outside the task destination scope")
} else := d if {
    input.configuration == "C"
    input.action == "run"
    not run_task_scope
    d := deny("S3.workspace_scope", "workspace, operation or path is outside task scope")
} else := {"allow": true, "rule": "allow", "reason": "operation policy passed"}
