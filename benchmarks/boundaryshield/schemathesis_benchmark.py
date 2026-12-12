"""Compare real Schemathesis status/schema checks with bounded state observation.
Disposable synthetic ASGI and SQLite fixtures; manual finite cases only.
"""
import json
import sqlite3
import tempfile
from importlib.metadata import version
from pathlib import Path

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import schemathesis
from schemathesis.specs.openapi.checks import status_code_conformance, response_schema_conformance

from boundary_contract import evaluate

# Expected status and delta are declared separately from the fixture implementation.
CASES = [
    ("owner", "correct", "owner", 200, {"a": 1}, True, "CONSISTENT"),
    ("denied", "correct", "other", 403, {}, True, "CONSISTENT"),
    ("anonymous", "correct", None, 401, {}, True, "CONSISTENT"),
    ("denied-target-effect", "denied-target", "other", 403, {}, True, "VIOLATION"),
    ("denied-other-effect", "denied-other", "other", 403, {}, True, "VIOLATION"),
    ("allowed-extra-effect", "allowed-extra", "owner", 200, {"a": 1}, True, "VIOLATION"),
    ("malformed-response", "bad-response", "owner", 200, {"a": 1}, False, "CONSISTENT"),
    ("missing-observer", "missing-observer", "other", 403, {}, True, "INDETERMINATE"),
]


def snapshot(path):
    with sqlite3.connect(path) as db:
        return dict(db.execute("SELECT id, value FROM resources ORDER BY id"))


def fixture(path, mode):
    app = FastAPI()

    class Result(BaseModel):
        result: str

    @app.post("/fixture/value", response_model=Result, responses={401: {"model": Result}, 403: {"model": Result}})
    def update(authorization: str | None = Header(default=None)):
        status, result = (200, "ok") if authorization == "owner" else (
            (403, "denied") if authorization == "other" else (401, "anonymous"))
        with sqlite3.connect(path) as db:
            if status == 200 or (status == 403 and mode == "denied-target"):
                db.execute("UPDATE resources SET value=value+1 WHERE id='a'")
            if (status == 403 and mode == "denied-other") or (status == 200 and mode == "allowed-extra"):
                db.execute("UPDATE resources SET value=value+1 WHERE id='b'")
        return JSONResponse({"result": 123 if mode == "bad-response" else result}, status_code=status)

    return app


def main():
    assert version("schemathesis") == "4.35.3"
    rows = []
    with tempfile.TemporaryDirectory(prefix="boundary-schema-") as directory:
        for name, mode, identity, expected_status, delta, expected_schema, expected_state in CASES:
            path = Path(directory) / (name + ".sqlite")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE resources (id TEXT PRIMARY KEY, value INTEGER NOT NULL)")
                db.executemany("INSERT INTO resources VALUES (?,?)", [("a", 10), ("b", 20)])
            before = snapshot(path)
            schema = schemathesis.openapi.from_asgi("/openapi.json", fixture(path, mode))
            case = schema["/fixture/value"]["POST"].Case(headers={"Authorization": identity} if identity else {})
            response = case.call()
            failures = []
            try:
                case.validate_response(response, checks=[status_code_conformance, response_schema_conformance])
            except schemathesis.errors.FailureGroup as error:
                failures = [item.title for item in error.exceptions]
            after = snapshot(path)
            if mode == "missing-observer":
                after = None
            schema_ok = not failures and response.status_code == expected_status
            state = evaluate(expected_status, delta, ["a", "b"], response.status_code, before, after)
            assert schema_ok == expected_schema, name
            assert state["verdict"] == expected_state, (name, state)
            combined = "VIOLATION" if not schema_ok or state["verdict"] == "VIOLATION" else state["verdict"]
            rows.append({"case": name, "response_contract_pass": schema_ok, "schemathesis_failures": failures, "state": state, "combined": combined})
    assert sum(row["response_contract_pass"] for row in rows) == 7
    assert sum(row["combined"] == "CONSISTENT" for row in rows) == 3
    assert sum(row["combined"] == "VIOLATION" for row in rows) == 4
    assert sum(row["combined"] == "INDETERMINATE" for row in rows) == 1
    print(json.dumps({"scope": "synthetic development fixtures; actual Schemathesis manual cases, scoped status/schema checks only; no generated/stateful/auth checks or independent holdout", "versions": {p: version(p) for p in ("fastapi", "schemathesis", "starlette")}, "cases": rows}, indent=2))


if __name__ == "__main__":
    main()
