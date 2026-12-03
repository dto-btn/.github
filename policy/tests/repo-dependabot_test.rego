package repo_dependabot

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "dependabot.json",
    "dir": "repo-settings/example-repo"
}

valid_dependabot := {
    "alerts": true,
    "security_updates": true
}

violations(config) := result if {
    result := deny
        with input as config
        with data.conftest.file as mock_file
}

# --------------------------------------------------
# Valid configuration
# --------------------------------------------------

test_valid_dependabot_configuration if {
    violations(valid_dependabot) == set()
}

# --------------------------------------------------
# Disabled settings
# --------------------------------------------------

test_dependabot_alerts_disabled if {
    config := object.union(valid_dependabot, {
        "alerts": false
    })

    violations(config) == {
        "Dependabot setting 'alerts' must be enabled. Current value: false."
    }
}

test_dependabot_security_updates_disabled if {
    config := object.union(valid_dependabot, {
        "security_updates": false
    })

    violations(config) == {
        "Dependabot setting 'security_updates' must be enabled. Current value: false."
    }
}

test_all_dependabot_settings_disabled if {
    config := {
        "alerts": false,
        "security_updates": false
    }

    count(violations(config)) == 2
}

# --------------------------------------------------
# Missing configuration properties
# --------------------------------------------------

test_missing_dependabot_settings if {
    every setting in object.keys(valid_dependabot) {
        config := object.remove(valid_dependabot, [setting])

        violations(config) == {
            sprintf(
                "Dependabot setting '%s' must be enabled. Current value: missing.",
                [setting]
            )
        }
    }
}

test_empty_dependabot_configuration if {
    count(violations({})) == 2
}

# --------------------------------------------------
# Invalid configuration values
# --------------------------------------------------

test_invalid_dependabot_setting_types if {
    every setting in object.keys(valid_dependabot) {
        config := object.union(valid_dependabot, {
            setting: "true"
        })

        violations(config) == {
            sprintf(
                "Dependabot setting '%s' must be enabled. Current value: true.",
                [setting]
            )
        }
    }
}

test_invalid_dependabot_configuration_type if {
    violations([]) == {
        "Dependabot configuration must be a JSON object."
    }
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_other_configuration_files if {
    every filename in {
        "settings.json",
        "security.json",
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

test_ignore_dependabot_outside_repo_settings if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "dependabot.json",
            "dir": "other-directory/example-repo"
        }
}