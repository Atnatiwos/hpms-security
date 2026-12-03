from flask import Flask, jsonify, request

from auth.auth import secure_decode
from auth.idor import secure_get_record


app = Flask(__name__)


@app.get("/api/record/<record_id>")
def get_record(record_id: str):
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Unauthorized"}), 401
    try:
        claims = secure_decode(auth_header.split(" ", 1)[1])
    except Exception:
        return jsonify({"error": "Unauthorized"}), 401
    result = secure_get_record(record_id, claims["sub"])
    status = 200 if "error" not in result else (403 if result["error"] == "Forbidden" else 404)
    return jsonify(result), status


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
