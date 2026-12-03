package repo_settings

import rego.v1

# Only evaluate repo-settings/<repository>/settings.json
is_repo_settings if {
    data.conftest.file.name == "settings.json"
    regex.match("(^|/)repo-settings/[^/]+$", data.conftest.file.dir)
}

# Determine the repository name from the directory
repository_name := name if {
    parts := split(data.conftest.file.dir, "/")
    name := parts[count(parts) - 1]
    name != "github"
}

# Special case for the organization .github repository
repository_name := ".github" if {
    parts := split(data.conftest.file.dir, "/")
    parts[count(parts) - 1] == "github"
}

# Determine whether the repository already exists
repository_exists if {
    some repo in data.inventory.repositories
    lower(repo) == lower(input.name)
}

# Repository name must be defined
deny contains msg if {
    is_repo_settings
    not input.name
    msg := "Repository name must be defined."
}

# Repository name must match its directory
deny contains msg if {
    is_repo_settings
    input.name != repository_name
    msg := sprintf(
        "Repository name '%s' must match directory '%s'.",
        [input.name, repository_name]
    )
}

# Existing repositories must not be initialized
deny contains msg if {
    is_repo_settings
    repository_exists
    input.auto_init == true
    msg := sprintf(
        "Repository '%s' already exists. Set auto_init to false.",
        [input.name]
    )
}

# Repository visibility must be defined and valid
deny contains msg if {
    is_repo_settings
    visibility := object.get(input, "visibility", null)
    not visibility in {"public", "private", "internal"}
    msg := "Visibility must be public, private or internal."
}

# Public repositories cannot be private
deny contains msg if {
    is_repo_settings
    input.visibility == "public"
    input.private == true
    msg := "Public repositories must have private set to false."
}

# Private repositories cannot be public
deny contains msg if {
    is_repo_settings
    input.visibility == "private"
    input.private == false
    msg := "Private repositories must have private set to true."
}

# At least one merge method must be enabled
deny contains msg if {
    is_repo_settings
    input.allow_merge_commit == false
    input.allow_squash_merge == false
    input.allow_rebase_merge == false
    msg := "At least one merge method must be enabled."
}

# Validate squash merge commit title
deny contains msg if {
    is_repo_settings
    input.allow_squash_merge == true
    value := input.squash_merge_commit_title
    not value in {"PR_TITLE", "COMMIT_OR_PR_TITLE"}
    msg := "Invalid squash_merge_commit_title."
}

# Validate squash merge commit message
deny contains msg if {
    is_repo_settings
    input.allow_squash_merge == true
    value := input.squash_merge_commit_message
    not value in {"PR_BODY", "COMMIT_MESSAGES", "BLANK"}
    msg := "Invalid squash_merge_commit_message."
}

# Validate merge commit title
deny contains msg if {
    is_repo_settings
    input.allow_merge_commit == true
    value := input.merge_commit_title
    not value in {"PR_TITLE", "MERGE_MESSAGE"}
    msg := "Invalid merge_commit_title."
}

# Validate merge commit message
deny contains msg if {
    is_repo_settings
    input.allow_merge_commit == true
    value := input.merge_commit_message
    not value in {"PR_BODY", "PR_TITLE", "BLANK"}
    msg := "Invalid merge_commit_message."
}