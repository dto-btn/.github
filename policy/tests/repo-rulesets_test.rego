package repo_rulesets

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "default-branch.json",
    "dir": "repo-rulesets/ssc-assistant"
}

valid_ruleset := {
    "repository": "ssc-assistant",
    "name": "Protect Main",
    "target": "branch",
    "enforcement": "active",
    "rules": []
}

violations(config) := result if {
    result := deny
        with input as config
        with data.conftest.file as mock_file
}

# --------------------------------------------------
# Valid configuration
# --------------------------------------------------

test_valid_ruleset if {
    violations(valid_ruleset) == set()
}

# --------------------------------------------------
# GitHub-generated metadata
# --------------------------------------------------

test_forbidden_id if {
    config := object.union(valid_ruleset, {
        "id": 3743247
    })

    violations(config) == {
        "Remove the GitHub-generated property 'id' from the ruleset."
    }
}

test_forbidden_source_type if {
    config := object.union(valid_ruleset, {
        "source_type": "Repository"
    })

    violations(config) == {
        "Remove the GitHub-generated property 'source_type' from the ruleset."
    }
}

test_forbidden_source if {
    config := object.union(valid_ruleset, {
        "source": "dto-btn/ssc-assistant"
    })

    violations(config) == {
        "Remove the GitHub-generated property 'source' from the ruleset."
    }
}

test_all_forbidden_properties if {
    config := object.union(valid_ruleset, {
        "id": 3743247,
        "source_type": "Repository",
        "source": "dto-btn/ssc-assistant"
    })

    count(violations(config)) == 3
}

test_forbidden_null_properties if {
    every property in {"id", "source_type", "source"} {
        config := object.union(valid_ruleset, {
            property: null
        })

        violations(config) == {
            sprintf(
                "Remove the GitHub-generated property '%s' from the ruleset.",
                [property]
            )
        }
    }
}

# --------------------------------------------------
# Repository property
# --------------------------------------------------

test_missing_repository if {
    config := object.remove(valid_ruleset, ["repository"])

    violations(config) == {
        "Ruleset must define the 'repository' property as 'ssc-assistant'."
    }
}

test_null_repository if {
    config := object.union(valid_ruleset, {
        "repository": null
    })

    violations(config) == {
        "Ruleset must define the 'repository' property as 'ssc-assistant'."
    }
}

test_incorrect_repository if {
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
# Special .github repository
# --------------------------------------------------

test_valid_github_repository if {
    config := object.union(valid_ruleset, {
        "repository": ".github"
    })

    count(deny) == 0
        with input as config
        with data.conftest.file as {
            "name": "default-branch.json",
            "dir": "repo-rulesets/github"
        }
}

test_invalid_github_repository if {
    config := object.union(valid_ruleset, {
        "repository": "github"
    })

    deny == {
        "Ruleset repository 'github' must match repository '.github'."
    }
        with input as config
        with data.conftest.file as {
            "name": "default-branch.json",
            "dir": "repo-rulesets/github"
        }
}

# --------------------------------------------------
# Nested properties
# --------------------------------------------------

test_allow_nested_id_properties if {
    config := object.union(valid_ruleset, {
        "rules": [
            {
                "type": "required_status_checks",
                "parameters": {
                    "required_status_checks": [
                        {
                            "context": "Secret Scan",
                            "integration_id": 15368
                        }
                    ]
                }
            }
        ]
    })

    violations(config) == set()
}

# --------------------------------------------------
# Invalid configuration type
# --------------------------------------------------

test_invalid_ruleset_type if {
    violations([]) == {
        "Ruleset configuration must be a JSON object."
    }
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_repository_settings if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "settings.json",
            "dir": "repo-settings/ssc-assistant"
        }
}

test_ignore_non_json_ruleset_files if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "README.md",
            "dir": "repo-rulesets/ssc-assistant"
        }
}