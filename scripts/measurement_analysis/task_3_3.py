CIPHER_PREFERENCE_COLUMNS = (
    "TLS1.0 Cipher Suite Preference",
    "TLS1.1 Cipher Suite Preference",
    "TLS1.2 Cipher Suite Preference",
    "TLS1.3 Cipher Suite Preference",
)


def _preference_metrics(
    name: str,
    values: list[str],
    description: str,
) -> list[tuple[str, str, str]]:
    normalized = [(value or "").strip().lower() for value in values]
    client_count = normalized.count("client preference")
    server_count = normalized.count("server preference")
    determined = client_count + server_count
    client_percentage = (
        f"{100 * client_count / determined:.2f}" if determined else "N/A"
    )
    return [
        (f"{name}_determined", str(determined), description),
        (
            f"{name}_client_preference_count",
            str(client_count),
            "Client-preference results",
        ),
        (
            f"{name}_server_preference_count",
            str(server_count),
            "Server-preference results",
        ),
        (
            f"{name}_client_preference_percent",
            client_percentage,
            "Client-preference share",
        ),
        (
            f"{name}_not_determined",
            str(len(values) - determined),
            "Undetermined results",
        ),
    ]


def analyze(rows: list[dict[str, str]]) -> list[tuple[str, str, str]]:
    """Return preference and downgrade-protection metrics for Task 3.3."""
    metrics = []

    all_cipher_preferences = [
        row[column]
        for row in rows
        for column in CIPHER_PREFERENCE_COLUMNS
    ]
    metrics.extend(
        _preference_metrics(
            "cipher_suite_preference",
            all_cipher_preferences,
            "Cipher-suite preference by target and TLS version",
        )
    )

    for column in CIPHER_PREFERENCE_COLUMNS:
        version = column.removesuffix(" Cipher Suite Preference").lower().replace(".", "_")
        metrics.extend(
            _preference_metrics(
                f"cipher_suite_preference_{version}",
                [row[column] for row in rows],
                f"Cipher-suite preference for {version.upper().replace('_', '.')}",
            )
        )

    metrics.extend(
        _preference_metrics(
            "supported_group_preference",
            [row["TLS1.3 Group Preference"] for row in rows],
            "TLS 1.3 group preference without key share",
        )
    )

    statuses = [(row["SCSV status"] or "").strip().lower() for row in rows]
    supported = statuses.count("supported")
    unsupported = statuses.count("unsupported")
    determined = supported + unsupported
    protected_percentage = (
        f"{100 * supported / determined:.2f}" if determined else "N/A"
    )
    metrics.extend(
        [
            (
                "tls_downgrade_protection_determined",
                str(determined),
                "Targets with known SCSV status",
            ),
            (
                "tls_downgrade_protection_protected",
                str(supported),
                "Targets protected against downgrade",
            ),
            (
                "tls_downgrade_protection_protected_percent",
                protected_percentage,
                "Protected share of known SCSV results",
            ),
            (
                "tls_downgrade_protection_indeterminate",
                str(statuses.count("indeterminate")),
                "Indeterminate SCSV results",
            ),
            (
                "tls_downgrade_protection_unclassified",
                str(len(statuses) - determined - statuses.count("indeterminate")),
                "Blank or unknown SCSV results",
            ),
        ]
    )
    return metrics
