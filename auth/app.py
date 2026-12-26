"""Flask API endpoint demonstrating authenticated, owner-checked record access."""

# Flask provides the web application, JSON responses, and HTTP requests.
from flask import Flask, jsonify, request

from auth.auth import secure_decode
from auth.idor import secure_get_record


app = Flask(__name__)


@app.get("/api/record/<record_id>")
def get_record(record_id: str):
    """Authenticate a Bearer token and return a record only to its owner."""
    # Extract the Authorization header and require the Bearer scheme.
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        # Missing or malformed Authorization returns 401, not patient data.
        return jsonify({"error": "Unauthorized"}), 401
    try:
        # The token is the second whitespace-separated part after "Bearer".
        claims = secure_decode(auth_header.split(" ", 1)[1])
    except Exception:
        # Invalid or expired tokens do not reveal the verification reason.
        return jsonify({"error": "Unauthorized"}), 401
    # Cross-owner access is checked again in the secure IDOR helper.
    result = secure_get_record(record_id, claims["sub"])
    # Keep HTTP status consistent with the result: 200, 403, or 404.
    status = 200 if "error" not in result else (403 if result["error"] == "Forbidden" else 404)
    return jsonify(result), status


if __name__ == "__main__":
    # Start only when app.py is executed directly; do not expose debugger mode.
    app.run(host="127.0.0.1", port=5000, debug=False)
