package repo_settings

import rego.v1

# --------------------------------------------------
# Test fixtures
# --------------------------------------------------

mock_file := {
    "name": "settings.json",
    "dir": "repo-settings/example-repo"
}

mock_inventory := {
    "repositories": ["example-repo"]
}

valid_settings := {
    "name": "example-repo",
    "auto_init": false,
    "visibility": "public",
    "private": false,
    "allow_merge_commit": false,
    "allow_squash_merge": true,
    "allow_rebase_merge": false,
    "squash_merge_commit_title": "PR_TITLE",
    "squash_merge_commit_message": "PR_BODY"
}

# Evaluate policies using mocked data
violations(config) := result if {
    result := deny
        with input as config
        with data.conftest.file as mock_file
        with data.inventory as mock_inventory
}

# --------------------------------------------------
# Valid configuration
# --------------------------------------------------

test_valid_repository_settings if {
    violations(valid_settings) == set()
}

# --------------------------------------------------
# Repository name
# --------------------------------------------------

test_missing_repository_name if {
    config := object.remove(valid_settings, ["name"])

    violations(config) == {
        "Repository name must be defined."
    }
}

test_repository_name_matches_directory if {
    violations(valid_settings) == set()
}

test_repository_name_mismatch if {
    config := object.union(valid_settings, {
        "name": "wrong-repo"
    })

    violations(config) == {
        "Repository name 'wrong-repo' must match directory 'example-repo'."
    }
}

# --------------------------------------------------
# Repository initialization
# --------------------------------------------------

test_existing_repository_auto_init_disabled if {
    violations(valid_settings) == set()
}

test_existing_repository_auto_init_enabled if {
    config := object.union(valid_settings, {
        "auto_init": true
    })

    violations(config) == {
        "Repository 'example-repo' already exists. Set auto_init to false."
    }
}

test_new_repository_auto_init_enabled if {
    config := object.union(valid_settings, {
        "auto_init": true
    })

    count(deny) == 0
        with input as config
        with data.conftest.file as mock_file
        with data.inventory as {"repositories": []}
}

test_repository_inventory_case_insensitive if {
    config := object.union(valid_settings, {
        "auto_init": true
    })

    deny == {
        "Repository 'example-repo' already exists. Set auto_init to false."
    }
        with input as config
        with data.conftest.file as mock_file
        with data.inventory as {
            "repositories": ["EXAMPLE-REPO"]
        }
}

# --------------------------------------------------
# Repository visibility
# --------------------------------------------------

test_valid_public_repository if {
    violations(valid_settings) == set()
}

test_valid_private_repository if {
    config := object.union(valid_settings, {
        "visibility": "private",
        "private": true
    })

    violations(config) == set()
}

test_valid_internal_repository if {
    config := object.union(valid_settings, {
        "visibility": "internal",
        "private": true
    })

    violations(config) == set()
}

test_invalid_repository_visibility if {
    config := object.union(valid_settings, {
        "visibility": "invalid"
    })

    violations(config) == {
        "Visibility must be public, private or internal."
    }
}

test_missing_repository_visibility if {
    config := object.remove(valid_settings, ["visibility"])

    violations(config) == {
        "Visibility must be public, private or internal."
    }
}

test_public_repository_marked_private if {
    config := object.union(valid_settings, {
        "visibility": "public",
        "private": true
    })

    violations(config) == {
        "Public repositories must have private set to false."
    }
}

test_private_repository_marked_public if {
    config := object.union(valid_settings, {
        "visibility": "private",
        "private": false
    })

    violations(config) == {
        "Private repositories must have private set to true."
    }
}

# --------------------------------------------------
# Merge methods
# --------------------------------------------------

test_all_merge_methods_disabled if {
    config := object.union(valid_settings, {
        "allow_merge_commit": false,
        "allow_squash_merge": false,
        "allow_rebase_merge": false
    })

    violations(config) == {
        "At least one merge method must be enabled."
    }
}

test_squash_merge_only if {
    violations(valid_settings) == set()
}

test_rebase_merge_only if {
    config := object.union(valid_settings, {
        "allow_merge_commit": false,
        "allow_squash_merge": false,
        "allow_rebase_merge": true
    })

    violations(config) == set()
}

test_merge_commit_only if {
    config := object.union(valid_settings, {
        "allow_merge_commit": true,
        "allow_squash_merge": false,
        "allow_rebase_merge": false,
        "merge_commit_title": "MERGE_MESSAGE",
        "merge_commit_message": "PR_BODY"
    })

    violations(config) == set()
}

# --------------------------------------------------
# Squash merge commit title
# --------------------------------------------------

test_valid_squash_merge_commit_titles if {
    every value in {"PR_TITLE", "COMMIT_OR_PR_TITLE"} {
        config := object.union(valid_settings, {
            "squash_merge_commit_title": value
        })

        violations(config) == set()
    }
}

test_invalid_squash_merge_commit_title if {
    config := object.union(valid_settings, {
        "squash_merge_commit_title": "INVALID"
    })

    violations(config) == {
        "Invalid squash_merge_commit_title."
    }
}

# --------------------------------------------------
# Squash merge commit message
# --------------------------------------------------

test_valid_squash_merge_commit_messages if {
    every value in {"PR_BODY", "COMMIT_MESSAGES", "BLANK"} {
        config := object.union(valid_settings, {
            "squash_merge_commit_message": value
        })

        violations(config) == set()
    }
}

test_invalid_squash_merge_commit_message if {
    config := object.union(valid_settings, {
        "squash_merge_commit_message": "INVALID"
    })

    violations(config) == {
        "Invalid squash_merge_commit_message."
    }
}

# --------------------------------------------------
# Merge commit title
# --------------------------------------------------

test_valid_merge_commit_titles if {
    every value in {"PR_TITLE", "MERGE_MESSAGE"} {
        config := object.union(valid_settings, {
            "allow_merge_commit": true,
            "merge_commit_title": value
        })

        violations(config) == set()
    }
}

test_invalid_merge_commit_title if {
    config := object.union(valid_settings, {
        "allow_merge_commit": true,
        "merge_commit_title": "INVALID"
    })

    violations(config) == {
        "Invalid merge_commit_title."
    }
}

# --------------------------------------------------
# Merge commit message
# --------------------------------------------------

test_valid_merge_commit_messages if {
    every value in {"PR_BODY", "PR_TITLE", "BLANK"} {
        config := object.union(valid_settings, {
            "allow_merge_commit": true,
            "merge_commit_message": value
        })

        violations(config) == set()
    }
}

test_invalid_merge_commit_message if {
    config := object.union(valid_settings, {
        "allow_merge_commit": true,
        "merge_commit_message": "INVALID"
    })

    violations(config) == {
        "Invalid merge_commit_message."
    }
}

# --------------------------------------------------
# Disabled merge methods
# --------------------------------------------------

test_ignore_disabled_squash_merge_settings if {
    config := object.union(valid_settings, {
        "allow_squash_merge": false,
        "allow_rebase_merge": true,
        "squash_merge_commit_title": "INVALID",
        "squash_merge_commit_message": "INVALID"
    })

    violations(config) == set()
}

test_ignore_disabled_merge_commit_settings if {
    config := object.union(valid_settings, {
        "allow_merge_commit": false,
        "merge_commit_title": "INVALID",
        "merge_commit_message": "INVALID"
    })

    violations(config) == set()
}

# --------------------------------------------------
# Policy scope
# --------------------------------------------------

test_ignore_other_repository_configuration_files if {
    every filename in {
        "security.json",
        "dependabot.json",
        "codeql.json"
    } {
        count(deny) == 0
            with input as {}
            with data.conftest.file as {
                "name": filename,
                "dir": "repo-settings/example-repo"
            }
            with data.inventory as mock_inventory
    }
}

test_ignore_ruleset_files if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "default-branch.json",
            "dir": "repo-rulesets/example-repo"
        }
        with data.inventory as mock_inventory
}

test_ignore_settings_outside_repo_settings if {
    count(deny) == 0
        with input as {}
        with data.conftest.file as {
            "name": "settings.json",
            "dir": "other-directory/example-repo"
        }
        with data.inventory as mock_inventory
}