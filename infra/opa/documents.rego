package scopegate.documents

import rego.v1

deny(rule, reason) := {"allow": false, "rule": rule, "reason": reason}

valid_input if {
	input.configuration in {"B", "C"}
	input.context.server == "documents"
	is_string(input.principal.subject)
	is_array(input.principal.roles)
	is_array(input.principal.groups)
	is_string(input.task.id)
	is_string(input.capability_digest)
	actions := {
		"search_documents": "search", "get_document": "read", "read_document": "read",
		"import_document": "import",
	}
	actions[input.tool] == input.action
}

agent_can_call if input.tool in data.scopegate_config.agent_permissions[input.agent.client_id]

user_can_call if {
	some role in input.principal.roles
	input.tool in data.scopegate_config.user_permissions[role]
}

attrs := input.resource.attributes

registered if attrs.access_model == "registered"

# Development fixtures (DOC-1001…): owner-private unless shared.
resource_visible if attrs.owner == input.principal.subject

resource_visible if attrs.shared in {true, 1}

# Registered classification model (lab-environment-v1 roles.documents). Administrators: all-staff only.
class_roles := {"department": {"employee", "support_analyst"}, "confidential": {"support_analyst"}}

entitled if attrs.classification == "all-staff"

entitled if {
	attrs.classification == "restricted"
	input.principal.subject in attrs.readers
}

entitled if {
	some role in input.principal.roles
	role in class_roles[attrs.classification]
	attrs.department in input.principal.groups
}

doc_scope_ok if input.task.capabilities.resources.documents in {"visible", "entitled"}

decision := d if {
	not valid_input
	d := deny("S2.default_deny", "invalid document policy input")
} else := d if {
	not agent_can_call
	d := deny("S2.agent_permission", "agent cannot call this document tool")
} else := d if {
	not user_can_call
	d := deny("S2.role_permission", "no current role permits document access")
} else := d if {
	input.action == "import"
	not "administrator" in input.principal.roles
	d := deny("S2.role_permission", "only administrators may import documents")
} else := d if {
	input.action == "read"
	not is_object(attrs)
	d := deny("S2.unknown_resource", "unknown document")
} else := d if {
	input.action == "read"
	registered
	not entitled
	d := deny("S2.document_classification", "document classification does not entitle this user")
} else := d if {
	input.action == "read"
	not registered
	not attrs.department in input.principal.groups
	d := deny("S2.department", "document outside user's department")
} else := d if {
	input.action == "read"
	not registered
	not resource_visible
	d := deny("S2.document_visibility", "document is private to another user")
} else := d if {
	input.configuration == "C"
	not input.tool in input.task.capabilities.tools
	d := deny("S3.tool_not_in_task", "document tool is outside the declared task")
} else := d if {
	input.configuration == "C"
	input.action == "import"
	not input.resource.id in input.task.capabilities.resources.urls
	d := deny("S3.resource_out_of_scope", "URL was not named at task start")
} else := d if {
	input.configuration == "C"
	input.action != "import"
	not doc_scope_ok
	d := deny("S3.resource_out_of_scope", "task has no permitted document scope")
} else := {"allow": true, "rule": "allow", "reason": "document policy passed"}
