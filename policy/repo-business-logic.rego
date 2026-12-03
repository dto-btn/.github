package repo_business_logic

import rego.v1

# Only evaluate repository ruleset files
is_repo_ruleset if {
    endswith(data.conftest.file.name, ".json")
    regex.match("(^|/)repo-rulesets/[^/]+$", data.conftest.file.dir)
}

# Determine the configuration directory name
repository_directory := name if {
    parts := split(data.conftest.file.dir, "/")
    name := parts[count(parts) - 1]
}

# Map configuration directory to actual GitHub repository
repository_name := ".github" if {
    repository_directory == "github"
} else := repository_directory

# Corresponding repository settings file
settings_path := sprintf(
    "../repo-settings/%s/settings.json",
    [repository_directory]
)

# Check whether repository settings can be loaded
repository_settings_exist if {
    config := parse_config_file(settings_path)
    is_object(config)
}

# Rulesets must have corresponding repository settings
deny contains msg if {
    is_repo_ruleset
    not repository_settings_exist

    msg := sprintf(
        "Repository '%s' requires configuration file 'repo-settings/%s/settings.json'.",
        [repository_name, repository_directory]
    )
}