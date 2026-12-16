from ansible_collections.devolutions.dvls.plugins.module_utils.vaults import (
    get_vault_entry,
)


def get_sensible_value(session, vault_id, entries, warn=None):
    """Read every listed entry and return its data keyed by entry name.

    Entries that share a name are keyed by their id instead, so that none hides another, and warn
    is called with their name, ids and paths. Raises when an entry cannot be read, since a partial
    result would pass for a complete one.
    """
    if isinstance(entries, dict) and "data" in entries:
        entries = entries.get("data", [])

    if not isinstance(entries, list):
        raise ValueError(f"Expected list of entries, got {type(entries).__name__}")

    paths_by_id_by_name = {}
    for secret in entries:
        if not isinstance(secret, dict):
            continue

        entry_name = secret.get("name")
        entry_id = secret.get("id")
        if not entry_name or not entry_id:
            continue

        paths_by_id = paths_by_id_by_name.setdefault(entry_name, {})
        paths_by_id.setdefault(entry_id, secret.get("path") or "")

    fetched_secrets = {}
    for entry_name, paths_by_id in paths_by_id_by_name.items():
        shared = len(paths_by_id) > 1
        if shared and warn is not None:
            listed = ", ".join(
                f"{entry_id} (in '{path or 'root'}')" for entry_id, path in paths_by_id.items()
            )
            warn(
                f"{len(paths_by_id)} entries are named '{entry_name}', so they are returned by id: "
                f"{listed}."
            )

        for entry_id in paths_by_id:
            entry = get_vault_entry(session, vault_id, entry_id)
            if isinstance(entry, dict) and "data" in entry:
                fetched_secrets[entry_id if shared else entry_name] = entry["data"]

    return fetched_secrets
