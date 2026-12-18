import json
import os
import platform
import subprocess
from flask import Flask, jsonify, render_template, request

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
BIN_NAME = "cryptpulse.exe" if platform.system() == "Windows" else "cryptpulse"
BIN_PATH = os.path.join(ROOT_DIR, "backend", BIN_NAME)

app = Flask(__name__, template_folder=os.path.join(ROOT_DIR, "templates"))


def run_cli(args):
    if not os.path.isfile(BIN_PATH):
        return {"error": f"Backend binary not found at {BIN_PATH}"}, 500
    try:
        proc = subprocess.run(
            [BIN_PATH, *args],
            cwd=ROOT_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
        data = json.loads(proc.stdout.strip() or "{}")
        if proc.returncode != 0 or "error" in data:
            return data if "error" in data else {"error": proc.stderr.strip() or "Execution failed"}, 400
        return data, 200
    except json.JSONDecodeError:
        return {"error": "Invalid JSON returned by backend"}, 500
    except subprocess.SubprocessError as exc:
        return {"error": f"Backend process error: {exc}"}, 500


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/check")
def api_check():
    payload = request.get_json(silent=True) or {}
    password = payload.get("password", "")
    data, status = run_cli(["check", str(password)])
    return jsonify(data), status


@app.post("/api/generate")
def api_generate():
    p = request.get_json(silent=True) or {}
    args = [
        "generate",
        str(int(p.get("length", 16))),
        "1" if p.get("upper", True) else "0",
        "1" if p.get("lower", True) else "0",
        "1" if p.get("digits", True) else "0",
        "1" if p.get("symbols", True) else "0",
        "1" if p.get("excludeAmbiguous", False) else "0",
        str(int(p.get("minUpper", 0))),
        str(int(p.get("minLower", 0))),
        str(int(p.get("minDigits", 0))),
        str(int(p.get("minSymbols", 0))),
    ]
    data, status = run_cli(args)
    return jsonify(data), status


@app.post("/api/cipher")
def api_cipher():
    p = request.get_json(silent=True) or {}
    algo = str(p.get("algorithm", "caesar"))
    mode = str(p.get("mode", "encrypt"))
    key = str(p.get("key", ""))
    text = str(p.get("text", ""))
    data, status = run_cli(["cipher", algo, mode, key, text])
    return jsonify(data), status


@app.post("/api/crack")
def api_crack():
    p = request.get_json(silent=True) or {}
    text = str(p.get("text", ""))
    if not text.strip():
        return jsonify({"error": "Ciphertext is required for cracking."}), 400
    data, status = run_cli(["crack", text])
    return jsonify(data), status


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)

