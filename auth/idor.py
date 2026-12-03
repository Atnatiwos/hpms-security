RECORDS = {
    "P-10042": {"owner": "patient1", "name": "Alex Morgan", "diagnosis": "Hypertension"},
    "P-10043": {"owner": "patient2", "name": "Sam Lee", "diagnosis": "Asthma"},
}


# Intentionally vulnerable demonstration only.
def vulnerable_get_record(record_id: str) -> dict:
    return RECORDS.get(record_id, {"error": "Not found"})


def secure_get_record(record_id: str, logged_in_username: str) -> dict:
    record = RECORDS.get(record_id)
    if not record:
        return {"error": "Not found"}
    if record["owner"] != logged_in_username:
        return {"error": "Forbidden"}
    return record
