package repo_rulesets

import rego.v1

# --------------------------------------------------
# Policy scope and repository identification
# --------------------------------------------------

is_repo_ruleset if {
    endswith(data.conftest.file.name, ".json")
    regex.match("(^|/)repo-rulesets/[^/]+$", data.conftest.file.dir)
}

is_default_branch_ruleset if {
    is_repo_ruleset
    is_object(input)
    data.conftest.file.name == "default-branch.json"
}

# Determine the configuration directory name
repository_directory := name if {
    parts := split(data.conftest.file.dir, "/")
    name := parts[count(parts) - 1]
}

# Special handling for the organization .github repository
repository_name := ".github" if {
    repository_directory == "github"
} else := repository_directory

# --------------------------------------------------
# Ruleset portability
# --------------------------------------------------

forbidden_properties := {
    "id",
    "source_type",
    "source"
}

# Ruleset configuration must be a JSON object
deny contains msg if {
    is_repo_ruleset
    not is_object(input)

    msg := "Ruleset configuration must be a JSON object."
}

# Remove GitHub-generated metadata
deny contains msg if {
    is_repo_ruleset
    is_object(input)

    some property in forbidden_properties
    property in object.keys(input)

    msg := sprintf(
        "Remove the GitHub-generated property '%s' from the ruleset.",
        [property]
    )
}

# Repository property must be defined
deny contains msg if {
    is_repo_ruleset
    is_object(input)

    repository := object.get(input, "repository", null)
    repository == null

    msg := sprintf(
        "Ruleset must define the 'repository' property as '%s'.",
        [repository_name]
    )
}

# Repository property must match the mapped repository name
deny contains msg if {
    is_repo_ruleset
    is_object(input)

    repository := object.get(input, "repository", null)
    repository != null
    repository != repository_name

    msg := sprintf(
        "Ruleset repository '%v' must match repository '%s'.",
        [repository, repository_name]
    )
}

# --------------------------------------------------
# Universal governance - organization owner bypass
# --------------------------------------------------

has_organization_admin_bypass if {
    some actor in object.get(input, "bypass_actors", [])

    actor.actor_type == "OrganizationAdmin"
    actor.bypass_mode == "always"
    object.get(actor, "actor_id", null) == null
}

# Organization owners must always have bypass access
deny contains msg if {
    is_repo_ruleset
    is_object(input)
    not has_organization_admin_bypass

    msg := "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
}

# --------------------------------------------------
# Universal governance - default branch protection
# --------------------------------------------------

default_branch_ruleset_path := sprintf(
    "../repo-rulesets/%s/default-branch.json",
    [repository_directory]
)

# Determine whether a ruleset protects the default branch
protects_default_branch(config) if {
    config.target == "branch"
    config.enforcement == "active"

    branches := object.get(
        config,
        ["conditions", "ref_name", "include"],
        []
    )

    "~DEFAULT_BRANCH" in branches

    object.get(
        config,
        ["conditions", "ref_name", "exclude"],
        null
    ) == []
}

# Validate the incoming default branch ruleset directly
has_default_branch_protection if {
    is_default_branch_ruleset
    protects_default_branch(input)
}

# Locate default branch protection for other rulesets
has_default_branch_protection if {
    data.conftest.file.name != "default-branch.json"

    config := parse_config_file(default_branch_ruleset_path)
    protects_default_branch(config)
}

# Managed repositories must protect their default branch
deny contains msg if {
    is_repo_ruleset
    is_object(input)
    not has_default_branch_protection

    msg := sprintf(
        "Repository '%s' must have an active default-branch.json ruleset targeting ~DEFAULT_BRANCH with no exclusions.",
        [repository_name]
    )
}

# --------------------------------------------------
# Default branch protection - mandatory rules
# --------------------------------------------------

required_rule_types := {
    "deletion",
    "creation",
    "non_fast_forward",
    "pull_request",
    "required_status_checks",
    "code_scanning",
    "require_secret_scanning_alert_resolution"
}

forbidden_rule_types := {
    "update"
}

configured_rules := object.get(input, "rules", [])

configured_rule_types := {
    rule.type |
    some rule in configured_rules
}

# Required branch protection rules
deny contains msg if {
    is_default_branch_ruleset

    some rule_type in required_rule_types
    not rule_type in configured_rule_types

    msg := sprintf(
        "Default branch ruleset is missing required rule '%s'.",
        [rule_type]
    )
}

# Prohibited branch protection rules
deny contains msg if {
    is_default_branch_ruleset

    some rule_type in forbidden_rule_types
    rule_type in configured_rule_types

    msg := sprintf(
        "Default branch ruleset must not contain rule '%s'.",
        [rule_type]
    )
}

# --------------------------------------------------
# Default branch protection - mandatory parameters
# --------------------------------------------------

required_parameters := {
    "pull_request": {
        "require_code_owner_review": true,
        "require_last_push_approval": true,
        "required_review_thread_resolution": true,
        "require_extra_approval_for_unattributed_changes": true,
        "allowed_merge_methods": ["squash"]
    },
    "required_status_checks": {
        "do_not_enforce_on_create": false
    }
}

deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    some setting, expected in required_parameters[rule.type]

    actual := object.get(
        rule,
        ["parameters", setting],
        null
    )

    actual != expected

    msg := sprintf(
        "Rule '%s' requires '%s' to be %v.",
        [rule.type, setting, expected]
    )
}

# --------------------------------------------------
# Default branch protection - pull request approvals
# --------------------------------------------------

valid_approval_count(value) if {
    is_number(value)
    value == floor(value)
    value >= 1
    value <= 10
}

deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "pull_request"

    approvals := object.get(
        rule,
        ["parameters", "required_approving_review_count"],
        0
    )

    not valid_approval_count(approvals)

    msg := "Pull requests must require between 1 and 10 approving reviews."
}

# --------------------------------------------------
# Default branch protection - required status checks
# --------------------------------------------------

has_secret_scan(rule) if {
    some check in object.get(
        rule,
        ["parameters", "required_status_checks"],
        []
    )

    check.context == "Secret Scan"
}

deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "required_status_checks"

    not has_secret_scan(rule)

    msg := "Required status checks must include 'Secret Scan'."
}

# --------------------------------------------------
# Default branch protection - CodeQL
# --------------------------------------------------

security_thresholds := {
    "critical",
    "high_or_higher",
    "medium_or_higher",
    "all"
}

alert_thresholds := {
    "errors",
    "errors_and_warnings",
    "all"
}

has_codeql(rule) if {
    some tool in object.get(
        rule,
        ["parameters", "code_scanning_tools"],
        []
    )

    tool.tool == "CodeQL"
}

# CodeQL must be required
deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "code_scanning"

    not has_codeql(rule)

    msg := "Code scanning rules must require CodeQL."
}

# CodeQL security alert threshold
deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "code_scanning"

    some tool in rule.parameters.code_scanning_tools
    tool.tool == "CodeQL"

    threshold := object.get(
        tool,
        "security_alerts_threshold",
        null
    )

    not threshold in security_thresholds

    msg := "CodeQL security alert threshold must be critical or stricter."
}

# CodeQL alert threshold
deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "code_scanning"

    some tool in rule.parameters.code_scanning_tools
    tool.tool == "CodeQL"

    threshold := object.get(
        tool,
        "alerts_threshold",
        null
    )

    not threshold in alert_thresholds

    msg := "CodeQL alert threshold must be errors or stricter."
}

# --------------------------------------------------
# Default branch protection - secret scanning
# --------------------------------------------------

deny contains msg if {
    is_default_branch_ruleset

    some rule in configured_rules
    rule.type == "require_secret_scanning_alert_resolution"

    secret_types := object.get(
        rule,
        ["parameters", "secret_types"],
        []
    )

    not "provider_patterns" in secret_types

    msg := "Secret scanning alert resolution must include provider_patterns."
}