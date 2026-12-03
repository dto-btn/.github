package repo_codeql

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "codeql.json",
    "dir": "repo-settings/example-repo"
}

valid_codeql := {
    "state": "configured",
    "query_suite": "extended",
    "threat_model": "remote",
    "runner_type": "standard"
}

violations(config) := result if {
    result := deny
        with input as config
        with data.conftest.file as mock_file
}

# --------------------------------------------------
# Valid configuration
# --------------------------------------------------

test_valid_codeql_configuration if {
    violations(valid_codeql) == set()
}

# --------------------------------------------------
# Invalid configuration values
# --------------------------------------------------

test_codeql_disabled if {
    config := object.union(valid_codeql, {
        "state": "not-configured"
    })

    violations(config) == {
        "CodeQL setting 'state' must be 'configured'. Current value: not-configured."
    }
}

test_codeql_default_query_suite if {
    config := object.union(valid_codeql, {
        "query_suite": "default"
    })

    violations(config) == {
        "CodeQL setting 'query_suite' must be 'extended'. Current value: default."
    }
}

test_codeql_invalid_threat_model if {
    config := object.union(valid_codeql, {
        "threat_model": "invalid"
    })

    violations(config) == {
        "CodeQL setting 'threat_model' must be 'remote'. Current value: invalid."
    }
}

test_codeql_invalid_runner_type if {
    config := object.union(valid_codeql, {
        "runner_type": "invalid"
    })

    violations(config) == {
        "CodeQL setting 'runner_type' must be 'standard'. Current value: invalid."
    }
}

# --------------------------------------------------
# Missing configuration properties
# --------------------------------------------------

test_missing_codeql_settings if {
    every setting, expected in valid_codeql {
        config := object.remove(valid_codeql, [setting])

        violations(config) == {
            sprintf(
                "CodeQL setting '%s' must be '%v'. Current value: missing.",
                [setting, expected]
            )
        }
    }
}

test_empty_codeql_configuration if {
    count(violations({})) == 4
}

test_invalid_codeql_configuration_type if {
    violations([]) == {
        "CodeQL configuration must be a JSON object."
    }
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_other_configuration_files if {
    every filename in {
        "settings.json",
        "security.json",
        "dependabot.json"
    } {
        count(deny) == 0
            with input as {}
            with data.conftest.file as {
                "name": filename,
                "dir": "repo-settings/example-repo"
            }
    }
}

test_ignore_codeql_outside_repo_settings if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "codeql.json",
            "dir": "other-directory/example-repo"
        }
}