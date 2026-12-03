package repo_security

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "security.json",
    "dir": "repo-settings/example-repo"
}

valid_security := {
    "security_and_analysis": {
        "advanced_security": {"status": "enabled"},
        "secret_scanning": {"status": "enabled"},
        "secret_scanning_validity_checks": {"status": "enabled"},
        "secret_scanning_non_provider_patterns": {"status": "enabled"},
        "secret_scanning_ai_detection": {"status": "enabled"},
        "secret_scanning_delegated_alert_dismissal": {"status": "enabled"},
        "secret_scanning_push_protection": {"status": "enabled"}
    }
}

security_features := object.keys(
    valid_security.security_and_analysis
)

# Evaluate policies using mocked file metadata
violations(config) := result if {
    result := deny
        with input as config
        with data.conftest.file as mock_file
}

# Replace an individual security feature
with_feature(feature, value) := {
    "security_and_analysis": object.union(
        object.remove(
            valid_security.security_and_analysis,
            [feature]
        ),
        {feature: value}
    )
}

# --------------------------------------------------
# Valid security configuration
# --------------------------------------------------

test_all_security_features_enabled if {
    violations(valid_security) == set()
}

# --------------------------------------------------
# Disabled security features
# --------------------------------------------------

test_disabled_security_features if {
    every feature in security_features {
        config := with_feature(feature, {"status": "disabled"})

        violations(config) == {
            sprintf(
                "Security feature '%s' must be enabled. Current status: disabled.",
                [feature]
            )
        }
    }
}

# --------------------------------------------------
# Missing security features
# --------------------------------------------------

test_missing_security_features if {
    every feature in security_features {
        config := {
            "security_and_analysis": object.remove(
                valid_security.security_and_analysis,
                [feature]
            )
        }

        violations(config) == {
            sprintf(
                "Security feature '%s' must be enabled. Current status: missing.",
                [feature]
            )
        }
    }
}

# --------------------------------------------------
# Missing status properties
# --------------------------------------------------

test_missing_security_status if {
    every feature in security_features {
        config := with_feature(feature, {})

        violations(config) == {
            sprintf(
                "Security feature '%s' must be enabled. Current status: missing.",
                [feature]
            )
        }
    }
}

# --------------------------------------------------
# Invalid status values
# --------------------------------------------------

test_invalid_security_status if {
    every feature in security_features {
        config := with_feature(feature, {"status": "invalid"})

        violations(config) == {
            sprintf(
                "Security feature '%s' must be enabled. Current status: invalid.",
                [feature]
            )
        }
    }
}

# --------------------------------------------------
# Missing security configuration
# --------------------------------------------------

test_missing_security_and_analysis if {
    expected := {
        sprintf(
            "Security feature '%s' must be enabled. Current status: missing.",
            [feature]
        ) |
        some feature in security_features
    }

    violations({}) == expected
}

test_empty_security_and_analysis if {
    count(violations({"security_and_analysis": {}})) == 7
}

# --------------------------------------------------
# Multiple simultaneous violations
# --------------------------------------------------

test_multiple_disabled_security_features if {
    config := {
        "security_and_analysis": {
            feature: {"status": "disabled"} |
            some feature in security_features
        }
    }

    count(violations(config)) == 7
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_other_repository_configuration_files if {
    every filename in {
        "settings.json",
        "dependabot.json",
        "codeql.json"
    } {
        count(deny) == 0
            with input as {}
            with data.conftest.file as {
                "name": filename,
                "dir": "repo-settings/example-repo"
            }
    }
}

test_ignore_ruleset_files if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "default-branch.json",
            "dir": "repo-rulesets/example-repo"
        }
}

test_ignore_security_outside_repo_settings if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "security.json",
            "dir": "other-directory/example-repo"
        }
}