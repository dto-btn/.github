package repo_security

import rego.v1

# Only evaluate repo-settings/<repository>/security.json
is_repo_security if {
    data.conftest.file.name == "security.json"
    regex.match("(^|/)repo-settings/[^/]+$", data.conftest.file.dir)
}

# Mandatory repository security controls
required_security_features := {
    "advanced_security",
    "secret_scanning",
    "secret_scanning_validity_checks",
    "secret_scanning_non_provider_patterns",
    "secret_scanning_ai_detection",
    "secret_scanning_delegated_alert_dismissal",
    "secret_scanning_push_protection"
}

# All mandatory security features must be enabled
deny contains msg if {
    is_repo_security

    some feature in required_security_features

    status := object.get(
        input,
        ["security_and_analysis", feature, "status"],
        "missing"
    )

    status != "enabled"

    msg := sprintf(
        "Security feature '%s' must be enabled. Current status: %v.",
        [feature, status]
    )
}