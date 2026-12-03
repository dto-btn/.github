package repo_template

import rego.v1

# Only evaluate the generated repository file inventory
is_repo_template if {
    data.conftest.file.name == "repo-template-inventory.json"
}

# Mandatory repository configuration files
required_settings_files := {
    "settings.json",
    "security.json",
    "dependabot.json",
    "codeql.json"
}

# Mandatory repository ruleset files
required_ruleset_files := {
    "default-branch.json"
}

# Mandatory repository settings files must exist
deny contains msg if {
    is_repo_template

    some repo in input.repositories
    some filename in required_settings_files

    path := sprintf(
        "repo-settings/%s/%s",
        [repo.name, filename]
    )

    not path in repo.files

    msg := sprintf(
        "Repository '%s' is missing required configuration file: %s.",
        [repo.name, path]
    )
}

# Mandatory repository ruleset files must exist
deny contains msg if {
    is_repo_template

    some repo in input.repositories
    some filename in required_ruleset_files

    path := sprintf(
        "repo-rulesets/%s/%s",
        [repo.name, filename]
    )

    not path in repo.files

    msg := sprintf(
        "Repository '%s' is missing required ruleset file: %s.",
        [repo.name, path]
    )
}

# Reject unsupported repository settings files
deny contains msg if {
    is_repo_template

    some repo in input.repositories
    some path in repo.files

    prefix := sprintf("repo-settings/%s/", [repo.name])
    startswith(path, prefix)

    filename := trim_prefix(path, prefix)

    not filename in required_settings_files

    msg := sprintf(
        "Repository '%s' contains unsupported configuration file: %s.",
        [repo.name, path]
    )
}