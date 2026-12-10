from flask import jsonify


def error_response(message: str, code: str, status: int) -> tuple:
    return jsonify({"status": "error", "data": {"message": message, "code": code}}), status
