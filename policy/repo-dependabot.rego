package repo_dependabot

import rego.v1

# Only evaluate repo-settings/<repository>/dependabot.json
is_repo_dependabot if {
    data.conftest.file.name == "dependabot.json"
    regex.match("(^|/)repo-settings/[^/]+$", data.conftest.file.dir)
}

# Mandatory Dependabot configuration
required_settings := {
    "alerts": true,
    "security_updates": true
}

# Configuration must be a JSON object
deny contains msg if {
    is_repo_dependabot
    not is_object(input)

    msg := "Dependabot configuration must be a JSON object."
}

# All mandatory Dependabot settings must be enabled
deny contains msg if {
    is_repo_dependabot
    is_object(input)

    some setting, expected in required_settings

    actual := object.get(input, setting, "missing")
    actual != expected

    msg := sprintf(
        "Dependabot setting '%s' must be enabled. Current value: %v.",
        [setting, actual]
    )
}