package repo_rulesets

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "default-branch.json",
    "dir": "repo-rulesets/ssc-assistant"
}

organization_admin := {
    "actor_id": null,
    "actor_type": "OrganizationAdmin",
    "bypass_mode": "always"
}

valid_ruleset := {
    "repository": "ssc-assistant",
    "name": "Protect Main",
    "target": "branch",
    "enforcement": "active",
    "conditions": {
        "ref_name": {
            "exclude": [],
            "include": ["~DEFAULT_BRANCH"]
        }
    },
    "rules": [
        {
            "type": "deletion"
        },
        {
            "type": "creation"
        },
        {
            "type": "non_fast_forward"
        },
        {
            "type": "pull_request",
            "parameters": {
                "required_approving_review_count": 1,
                "dismiss_stale_reviews_on_push": false,
                "required_reviewers": [],
                "require_code_owner_review": true,
                "dismissal_restriction": {
                    "enabled": false,
                    "allowed_actors": []
                },
                "require_last_push_approval": true,
                "required_review_thread_resolution": true,
                "require_extra_approval_for_unattributed_changes": true,
                "allowed_merge_methods": ["squash"]
            }
        },
        {
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": false,
                "do_not_enforce_on_create": false,
                "required_status_checks": [
                    {
                        "context": "Secret Scan"
                    }
                ]
            }
        },
        {
            "type": "code_scanning",
            "parameters": {
                "code_scanning_tools": [
                    {
                        "tool": "CodeQL",
                        "security_alerts_threshold": "critical",
                        "alerts_threshold": "errors"
                    }
                ]
            }
        },
        {
            "type": "require_secret_scanning_alert_resolution",
            "parameters": {
                "secret_types": ["provider_patterns"]
            }
        }
    ],
    "bypass_actors": [organization_admin]
}

valid_release_ruleset := {
    "repository": "ssc-assistant",
    "name": "Protect Release Branches",
    "target": "branch",
    "enforcement": "active",
    "conditions": {
        "ref_name": {
            "exclude": [],
            "include": ["refs/heads/release/*"]
        }
    },
    "rules": [
        {"type": "deletion"}
    ],
    "bypass_actors": [organization_admin]
}

# --------------------------------------------------
# Mock filesystem
# --------------------------------------------------

mock_files := {
    "../repo-rulesets/ssc-assistant/default-branch.json": valid_ruleset,
    "../repo-rulesets/github/default-branch.json": object.union(
        valid_ruleset,
        {"repository": ".github"}
    ),
    "../repo-rulesets/inactive-repo/default-branch.json": object.union(
        valid_ruleset,
        {
            "repository": "inactive-repo",
            "enforcement": "disabled"
        }
    )
}

mock_parse_config_file(path) := mock_files[path]

# --------------------------------------------------
# Test helpers
# --------------------------------------------------

violations_for(config, filename, directory) := result if {
    result := deny
        with input as config
        with data.conftest.file as {
            "name": filename,
            "dir": directory
        }
        with parse_config_file as mock_parse_config_file
}

violations(config) := violations_for(
    config,
    mock_file.name,
    mock_file.dir
)

# Retrieve a rule from the valid baseline
get_rule(rule_type) := rule if {
    some rule in valid_ruleset.rules
    rule.type == rule_type
}

# Remove a rule from the baseline
without_rule(rule_type) := object.union(
    valid_ruleset,
    {
        "rules": [
            rule |
            some rule in valid_ruleset.rules
            rule.type != rule_type
        ]
    }
)

# Replace a rule without recursively merging its parameters
with_rule(rule_type, replacement) := object.union(
    valid_ruleset,
    {
        "rules": array.concat(
            [
                rule |
                some rule in valid_ruleset.rules
                rule.type != rule_type
            ],
            [replacement]
        )
    }
)

# Replace all parameters for a rule
with_parameters(rule_type, parameters) := with_rule(
    rule_type,
    {
        "type": rule_type,
        "parameters": parameters
    }
)

# Replace an individual rule parameter
with_parameter(rule_type, parameter, value) := config if {
    rule := get_rule(rule_type)

    parameters := object.union(
        object.remove(rule.parameters, [parameter]),
        {parameter: value}
    )

    config := with_parameters(rule_type, parameters)
}

# Remove an individual rule parameter
without_parameter(rule_type, parameter) := config if {
    rule := get_rule(rule_type)

    parameters := object.remove(
        rule.parameters,
        [parameter]
    )

    config := with_parameters(rule_type, parameters)
}

# --------------------------------------------------
# Valid configurations
# --------------------------------------------------

test_valid_default_branch_ruleset if {
    violations(valid_ruleset) == set()
}

test_valid_release_branch_ruleset if {
    violations_for(
        valid_release_ruleset,
        "release-branch.json",
        "repo-rulesets/ssc-assistant"
    ) == set()
}

test_invalid_ruleset_type if {
    violations([]) == {
        "Ruleset configuration must be a JSON object."
    }
}

# --------------------------------------------------
# GitHub-generated metadata
# --------------------------------------------------

test_forbidden_export_properties if {
    every property, value in {
        "id": 3743247,
        "source_type": "Repository",
        "source": "dto-btn/ssc-assistant"
    } {
        config := object.union(
            valid_ruleset,
            {property: value}
        )

        violations(config) == {
            sprintf(
                "Remove the GitHub-generated property '%s' from the ruleset.",
                [property]
            )
        }
    }
}

test_all_forbidden_export_properties if {
    config := object.union(valid_ruleset, {
        "id": 3743247,
        "source_type": "Repository",
        "source": "dto-btn/ssc-assistant"
    })

    count(violations(config)) == 3
}

test_forbidden_null_properties if {
    every property in {"id", "source_type", "source"} {
        config := object.union(
            valid_ruleset,
            {property: null}
        )

        violations(config) == {
            sprintf(
                "Remove the GitHub-generated property '%s' from the ruleset.",
                [property]
            )
        }
    }
}

test_allow_status_check_integration_id if {
    config := with_parameter(
        "required_status_checks",
        "required_status_checks",
        [
            {
                "context": "Secret Scan",
                "integration_id": 15368
            }
        ]
    )

    violations(config) == set()
}

# --------------------------------------------------
# Repository identity
# --------------------------------------------------

test_missing_repository_property if {
    config := object.remove(valid_ruleset, ["repository"])

    violations(config) == {
        "Ruleset must define the 'repository' property as 'ssc-assistant'."
    }
}

test_null_repository_property if {
    config := object.union(valid_ruleset, {
        "repository": null
    })

    violations(config) == {
        "Ruleset must define the 'repository' property as 'ssc-assistant'."
    }
}

test_incorrect_repository_property if {
    config := object.union(valid_ruleset, {
        "repository": "wrong-repo"
    })

    violations(config) == {
        "Ruleset repository 'wrong-repo' must match repository 'ssc-assistant'."
    }
}

test_repository_with_organization_prefix if {
    config := object.union(valid_ruleset, {
        "repository": "dto-btn/ssc-assistant"
    })

    violations(config) == {
        "Ruleset repository 'dto-btn/ssc-assistant' must match repository 'ssc-assistant'."
    }
}

# --------------------------------------------------
# Special .github repository handling
# --------------------------------------------------

test_valid_github_repository if {
    config := object.union(valid_ruleset, {
        "repository": ".github"
    })

    violations_for(
        config,
        "default-branch.json",
        "repo-rulesets/github"
    ) == set()
}

test_invalid_github_repository if {
    config := object.union(valid_ruleset, {
        "repository": "github"
    })

    violations_for(
        config,
        "default-branch.json",
        "repo-rulesets/github"
    ) == {
        "Ruleset repository 'github' must match repository '.github'."
    }
}

test_github_default_branch_ruleset_path if {
    default_branch_ruleset_path ==
        "../repo-rulesets/github/default-branch.json"
        with data.conftest.file as {
            "name": "release-branch.json",
            "dir": "repo-rulesets/github"
        }
}

test_github_additional_ruleset if {
    config := object.union(valid_release_ruleset, {
        "repository": ".github"
    })

    violations_for(
        config,
        "release-branch.json",
        "repo-rulesets/github"
    ) == set()
}

# --------------------------------------------------
# Organization owner bypass
# --------------------------------------------------

test_missing_bypass_actors if {
    config := object.remove(valid_ruleset, ["bypass_actors"])

    violations(config) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

test_empty_bypass_actors if {
    config := object.union(valid_ruleset, {
        "bypass_actors": []
    })

    violations(config) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

test_organization_admin_pr_only_bypass if {
    config := object.union(valid_ruleset, {
        "bypass_actors": [
            {
                "actor_id": null,
                "actor_type": "OrganizationAdmin",
                "bypass_mode": "pull_request"
            }
        ]
    })

    violations(config) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

test_organization_admin_invalid_actor_id if {
    config := object.union(valid_ruleset, {
        "bypass_actors": [
            {
                "actor_id": 123,
                "actor_type": "OrganizationAdmin",
                "bypass_mode": "always"
            }
        ]
    })

    violations(config) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

test_repository_admin_cannot_replace_organization_admin if {
    config := object.union(valid_ruleset, {
        "bypass_actors": [
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "always"
            }
        ]
    })

    violations(config) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

test_additional_bypass_actors_allowed if {
    config := object.union(valid_ruleset, {
        "bypass_actors": [
            organization_admin,
            {
                "actor_id": 12345,
                "actor_type": "Team",
                "bypass_mode": "pull_request"
            }
        ]
    })

    violations(config) == set()
}

test_release_ruleset_requires_organization_admin if {
    config := object.union(valid_release_ruleset, {
        "bypass_actors": []
    })

    violations_for(
        config,
        "release-branch.json",
        "repo-rulesets/ssc-assistant"
    ) == {
        "Ruleset must include OrganizationAdmin with bypass_mode set to 'always'."
    }
}

# --------------------------------------------------
# Mandatory default branch protection
# --------------------------------------------------

default_branch_violation := "Repository 'ssc-assistant' must have an active default-branch.json ruleset targeting ~DEFAULT_BRANCH with no exclusions."

test_default_branch_ruleset_disabled if {
    config := object.union(valid_ruleset, {
        "enforcement": "disabled"
    })

    violations(config) == {
        default_branch_violation
    }
}

test_default_branch_ruleset_evaluate_only if {
    config := object.union(valid_ruleset, {
        "enforcement": "evaluate"
    })

    violations(config) == {
        default_branch_violation
    }
}

test_default_branch_ruleset_wrong_target if {
    config := object.union(valid_ruleset, {
        "target": "tag"
    })

    violations(config) == {
        default_branch_violation
    }
}

test_default_branch_not_targeted if {
    config := object.union(valid_ruleset, {
        "conditions": {
            "ref_name": {
                "include": ["refs/heads/release/*"],
                "exclude": []
            }
        }
    })

    violations(config) == {
        default_branch_violation
    }
}

test_default_branch_exclusions_not_allowed if {
    config := object.union(valid_ruleset, {
        "conditions": {
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": ["refs/heads/main"]
            }
        }
    })

    violations(config) == {
        default_branch_violation
    }
}

test_missing_branch_conditions if {
    config := object.remove(valid_ruleset, ["conditions"])

    violations(config) == {
        default_branch_violation
    }
}

test_additional_target_branches_allowed if {
    config := object.union(valid_ruleset, {
        "conditions": {
            "ref_name": {
                "include": [
                    "~DEFAULT_BRANCH",
                    "refs/heads/release/*"
                ],
                "exclude": []
            }
        }
    })

    violations(config) == set()
}

test_release_ruleset_without_default_branch_ruleset if {
    config := object.union(valid_release_ruleset, {
        "repository": "missing-repo"
    })

    violations_for(
        config,
        "release-branch.json",
        "repo-rulesets/missing-repo"
    ) == {
        "Repository 'missing-repo' must have an active default-branch.json ruleset targeting ~DEFAULT_BRANCH with no exclusions."
    }
}

test_release_ruleset_with_disabled_default_branch_ruleset if {
    config := object.union(valid_release_ruleset, {
        "repository": "inactive-repo"
    })

    violations_for(
        config,
        "release-branch.json",
        "repo-rulesets/inactive-repo"
    ) == {
        "Repository 'inactive-repo' must have an active default-branch.json ruleset targeting ~DEFAULT_BRANCH with no exclusions."
    }
}

# --------------------------------------------------
# Mandatory branch protection rules
# --------------------------------------------------

test_each_required_rule_must_exist if {
    every rule_type in {
        "deletion",
        "creation",
        "non_fast_forward",
        "pull_request",
        "required_status_checks",
        "code_scanning",
        "require_secret_scanning_alert_resolution"
    } {
        config := without_rule(rule_type)

        violations(config) == {
            sprintf(
                "Default branch ruleset is missing required rule '%s'.",
                [rule_type]
            )
        }
    }
}

test_missing_all_rules if {
    config := object.remove(valid_ruleset, ["rules"])

    count(violations(config)) == 7
}

test_empty_rules if {
    config := object.union(valid_ruleset, {
        "rules": []
    })

    count(violations(config)) == 7
}

test_restrict_updates_not_allowed if {
    config := object.union(valid_ruleset, {
        "rules": array.concat(
            valid_ruleset.rules,
            [{"type": "update"}]
        )
    })

    violations(config) == {
        "Default branch ruleset must not contain rule 'update'."
    }
}

test_additional_protection_rules_allowed if {
    config := object.union(valid_ruleset, {
        "rules": array.concat(
            valid_ruleset.rules,
            [{"type": "required_signatures"}]
        )
    })

    violations(config) == set()
}

# --------------------------------------------------
# Mandatory pull request parameters
# --------------------------------------------------

test_required_pull_request_parameters_cannot_be_disabled if {
    every parameter in {
        "require_code_owner_review",
        "require_last_push_approval",
        "required_review_thread_resolution",
        "require_extra_approval_for_unattributed_changes"
    } {
        config := with_parameter(
            "pull_request",
            parameter,
            false
        )

        violations(config) == {
            sprintf(
                "Rule 'pull_request' requires '%s' to be true.",
                [parameter]
            )
        }
    }
}

test_required_pull_request_parameters_cannot_be_removed if {
    every parameter in {
        "require_code_owner_review",
        "require_last_push_approval",
        "required_review_thread_resolution",
        "require_extra_approval_for_unattributed_changes"
    } {
        config := without_parameter(
            "pull_request",
            parameter
        )

        violations(config) == {
            sprintf(
                "Rule 'pull_request' requires '%s' to be true.",
                [parameter]
            )
        }
    }
}

test_only_squash_merging_allowed if {
    every methods in [
        ["merge"],
        ["rebase"],
        ["squash", "merge"],
        ["squash", "rebase"],
        []
    ] {
        config := with_parameter(
            "pull_request",
            "allowed_merge_methods",
            methods
        )

        violations(config) == {
            sprintf(
                "Rule 'pull_request' requires 'allowed_merge_methods' to be %v.",
                [["squash"]]
            )
        }
    }
}

test_missing_allowed_merge_methods if {
    config := without_parameter(
        "pull_request",
        "allowed_merge_methods"
    )

    violations(config) == {
        sprintf(
            "Rule 'pull_request' requires 'allowed_merge_methods' to be %v.",
            [["squash"]]
        )
    }
}

test_dismiss_stale_reviews_allowed if {
    config := with_parameter(
        "pull_request",
        "dismiss_stale_reviews_on_push",
        true
    )

    violations(config) == set()
}

# --------------------------------------------------
# Pull request approval count
# --------------------------------------------------

test_valid_approval_counts if {
    every approvals in numbers.range(1, 10) {
        config := with_parameter(
            "pull_request",
            "required_approving_review_count",
            approvals
        )

        violations(config) == set()
    }
}

test_invalid_approval_counts if {
    every approvals in [0, -1, 11, 1.5, "1", null] {
        config := with_parameter(
            "pull_request",
            "required_approving_review_count",
            approvals
        )

        violations(config) == {
            "Pull requests must require between 1 and 10 approving reviews."
        }
    }
}

test_missing_approval_count if {
    config := without_parameter(
        "pull_request",
        "required_approving_review_count"
    )

    violations(config) == {
        "Pull requests must require between 1 and 10 approving reviews."
    }
}

# --------------------------------------------------
# Required status checks
# --------------------------------------------------

test_secret_scan_status_check_required if {
    config := with_parameter(
        "required_status_checks",
        "required_status_checks",
        [{"context": "Build"}]
    )

    violations(config) == {
        "Required status checks must include 'Secret Scan'."
    }
}

test_missing_required_status_checks if {
    config := without_parameter(
        "required_status_checks",
        "required_status_checks"
    )

    violations(config) == {
        "Required status checks must include 'Secret Scan'."
    }
}

test_empty_required_status_checks if {
    config := with_parameter(
        "required_status_checks",
        "required_status_checks",
        []
    )

    violations(config) == {
        "Required status checks must include 'Secret Scan'."
    }
}

test_additional_status_checks_allowed if {
    config := with_parameter(
        "required_status_checks",
        "required_status_checks",
        [
            {"context": "Secret Scan"},
            {"context": "Build"},
            {"context": "Unit Tests"}
        ]
    )

    violations(config) == set()
}

test_status_checks_enforced_on_creation if {
    config := with_parameter(
        "required_status_checks",
        "do_not_enforce_on_create",
        true
    )

    violations(config) == {
        "Rule 'required_status_checks' requires 'do_not_enforce_on_create' to be false."
    }
}

test_missing_status_check_creation_parameter if {
    config := without_parameter(
        "required_status_checks",
        "do_not_enforce_on_create"
    )

    violations(config) == {
        "Rule 'required_status_checks' requires 'do_not_enforce_on_create' to be false."
    }
}

test_strict_status_checks_allowed if {
    config := with_parameter(
        "required_status_checks",
        "strict_required_status_checks_policy",
        true
    )

    violations(config) == set()
}

# --------------------------------------------------
# CodeQL enforcement
# --------------------------------------------------

test_codeql_cannot_be_replaced if {
    config := with_parameter(
        "code_scanning",
        "code_scanning_tools",
        [
            {
                "tool": "Trivy",
                "security_alerts_threshold": "critical",
                "alerts_threshold": "errors"
            }
        ]
    )

    violations(config) == {
        "Code scanning rules must require CodeQL."
    }
}

test_missing_code_scanning_tools if {
    config := without_parameter(
        "code_scanning",
        "code_scanning_tools"
    )

    violations(config) == {
        "Code scanning rules must require CodeQL."
    }
}

test_empty_code_scanning_tools if {
    config := with_parameter(
        "code_scanning",
        "code_scanning_tools",
        []
    )

    violations(config) == {
        "Code scanning rules must require CodeQL."
    }
}

test_additional_code_scanning_tools_allowed if {
    config := with_parameter(
        "code_scanning",
        "code_scanning_tools",
        [
            {
                "tool": "CodeQL",
                "security_alerts_threshold": "critical",
                "alerts_threshold": "errors"
            },
            {
                "tool": "Trivy",
                "security_alerts_threshold": "critical",
                "alerts_threshold": "errors"
            }
        ]
    )

    violations(config) == set()
}

# --------------------------------------------------
# CodeQL security alert thresholds
# --------------------------------------------------

test_valid_codeql_security_thresholds if {
    every threshold in {
        "critical",
        "high_or_higher",
        "medium_or_higher",
        "all"
    } {
        config := with_parameter(
            "code_scanning",
            "code_scanning_tools",
            [
                {
                    "tool": "CodeQL",
                    "security_alerts_threshold": threshold,
                    "alerts_threshold": "errors"
                }
            ]
        )

        violations(config) == set()
    }
}

test_invalid_codeql_security_thresholds if {
    every threshold in ["none", "invalid", null] {
        config := with_parameter(
            "code_scanning",
            "code_scanning_tools",
            [
                {
                    "tool": "CodeQL",
                    "security_alerts_threshold": threshold,
                    "alerts_threshold": "errors"
                }
            ]
        )

        violations(config) == {
            "CodeQL security alert threshold must be critical or stricter."
        }
    }
}

test_missing_codeql_security_threshold if {
    config := with_parameter(
        "code_scanning",
        "code_scanning_tools",
        [
            {
                "tool": "CodeQL",
                "alerts_threshold": "errors"
            }
        ]
    )

    violations(config) == {
        "CodeQL security alert threshold must be critical or stricter."
    }
}

# --------------------------------------------------
# CodeQL alert thresholds
# --------------------------------------------------

test_valid_codeql_alert_thresholds if {
    every threshold in {
        "errors",
        "errors_and_warnings",
        "all"
    } {
        config := with_parameter(
            "code_scanning",
            "code_scanning_tools",
            [
                {
                    "tool": "CodeQL",
                    "security_alerts_threshold": "critical",
                    "alerts_threshold": threshold
                }
            ]
        )

        violations(config) == set()
    }
}

test_invalid_codeql_alert_thresholds if {
    every threshold in ["none", "invalid", null] {
        config := with_parameter(
            "code_scanning",
            "code_scanning_tools",
            [
                {
                    "tool": "CodeQL",
                    "security_alerts_threshold": "critical",
                    "alerts_threshold": threshold
                }
            ]
        )

        violations(config) == {
            "CodeQL alert threshold must be errors or stricter."
        }
    }
}

test_missing_codeql_alert_threshold if {
    config := with_parameter(
        "code_scanning",
        "code_scanning_tools",
        [
            {
                "tool": "CodeQL",
                "security_alerts_threshold": "critical"
            }
        ]
    )

    violations(config) == {
        "CodeQL alert threshold must be errors or stricter."
    }
}

# --------------------------------------------------
# Secret scanning alert resolution
# --------------------------------------------------

test_provider_patterns_required if {
    config := with_parameter(
        "require_secret_scanning_alert_resolution",
        "secret_types",
        []
    )

    violations(config) == {
        "Secret scanning alert resolution must include provider_patterns."
    }
}

test_missing_secret_types if {
    config := without_parameter(
        "require_secret_scanning_alert_resolution",
        "secret_types"
    )

    violations(config) == {
        "Secret scanning alert resolution must include provider_patterns."
    }
}

test_other_secret_types_cannot_replace_provider_patterns if {
    config := with_parameter(
        "require_secret_scanning_alert_resolution",
        "secret_types",
        ["custom_patterns"]
    )

    violations(config) == {
        "Secret scanning alert resolution must include provider_patterns."
    }
}

test_additional_secret_types_allowed if {
    config := with_parameter(
        "require_secret_scanning_alert_resolution",
        "secret_types",
        ["provider_patterns", "custom_patterns"]
    )

    violations(config) == set()
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_repository_settings_files if {
    every filename in {
        "settings.json",
        "security.json",
        "codeql.json",
        "dependabot.json"
    } {
        violations_for(
            {},
            filename,
            "repo-settings/ssc-assistant"
        ) == set()
    }
}

test_ignore_non_json_ruleset_files if {
    violations_for(
        {},
        "README.md",
        "repo-rulesets/ssc-assistant"
    ) == set()
}

test_ignore_json_outside_repo_rulesets if {
    violations_for(
        {},
        "default-branch.json",
        "other-directory/ssc-assistant"
    ) == set()
}

test_default_branch_baseline_not_applied_to_release_rulesets if {
    violations_for(
        valid_release_ruleset,
        "release-branch.json",
        "repo-rulesets/ssc-assistant"
    ) == set()
}