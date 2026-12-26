"""Demonstration data and access-control checks for patient records."""

# In-memory records map IDs to an owner and sample patient fields.
RECORDS = {
    "P-10042": {"owner": "patient1", "name": "Alex Morgan", "diagnosis": "Hypertension"},
    "P-10043": {"owner": "patient2", "name": "Sam Lee", "diagnosis": "Asthma"},
}


# Intentionally vulnerable demonstration: this function does not check ownership.
def vulnerable_get_record(record_id: str) -> dict:
    return RECORDS.get(record_id, {"error": "Not found"})


def secure_get_record(record_id: str, logged_in_username: str) -> dict:
    """Return a record only when it exists and belongs to the logged-in user."""
    # Use get instead of direct indexing so a missing ID gets a controlled response.
    record = RECORDS.get(record_id)
    if not record:
        # A missing record gets a clear not-found response.
        return {"error": "Not found"}
    if record["owner"] != logged_in_username:
        # Matching only the ID is insufficient; the owner must match the user.
        return {"error": "Forbidden"}
    return record
