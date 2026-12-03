package repo_codeql

import rego.v1

# Only evaluate repo-settings/<repository>/codeql.json
is_repo_codeql if {
    data.conftest.file.name == "codeql.json"
    regex.match("(^|/)repo-settings/[^/]+$", data.conftest.file.dir)
}

# Mandatory CodeQL configuration
required_settings := {
    "state": "configured",
    "query_suite": "extended",
    "threat_model": "remote",
    "runner_type": "standard"
}

# Configuration must be a JSON object
deny contains msg if {
    is_repo_codeql
    not is_object(input)

    msg := "CodeQL configuration must be a JSON object."
}

# All mandatory CodeQL settings must match the baseline
deny contains msg if {
    is_repo_codeql
    is_object(input)

    some setting, expected in required_settings

    actual := object.get(input, setting, "missing")
    actual != expected

    msg := sprintf(
        "CodeQL setting '%s' must be '%v'. Current value: %v.",
        [setting, expected, actual]
    )
}