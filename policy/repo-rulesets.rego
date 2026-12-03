package repo_rulesets

import rego.v1

# Only evaluate repository ruleset JSON files
is_repo_ruleset if {
    endswith(data.conftest.file.name, ".json")
    regex.match("(^|/)repo-rulesets/[^/]+$", data.conftest.file.dir)
}

# Determine the configuration directory name
repository_directory := name if {
    parts := split(data.conftest.file.dir, "/")
    name := parts[count(parts) - 1]
}

# Map the configuration directory to the actual repository
repository_name := ".github" if {
    repository_directory == "github"
} else := repository_directory

# GitHub-generated metadata that must be removed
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