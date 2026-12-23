"""The code against the copies in contracts/."""

import re
import subprocess
from pathlib import Path

import psycopg
import pytest
import yaml
from conftest import make_settings, migrate

from app.permissions import ROLE_PERMISSIONS, Permission, Role

CONTRACTS = Path(__file__).parent.parent / "contracts"
CONTRACT = yaml.safe_load((CONTRACTS / "openapi/identity.openapi.yaml").read_text(encoding="utf-8"))


def simplify(node, spec, optional_null=False):
    """Resolves references and drops what does not change the meaning (titles, descriptions, notation)."""
    if isinstance(node, list):
        return [simplify(n, spec) for n in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        target = spec
        for part in node["$ref"][2:].split("/"):
            target = target[part]
        return simplify(target, spec)
    if "properties" in node:
        required = set(node.get("required", []))
        return {
            "type": "object",
            "closed": node.get("additionalProperties") is False,
            "properties": {
                k: simplify(v, spec) | {"required": k in required} for k, v in node["properties"].items()
            },
        }
    out = {k: simplify(v, spec) for k, v in node.items() if k not in ("title", "description")}
    if out.get("default", 0) in (None, [], {}):
        del out["default"]
    if out.get("additionalProperties") is True:
        del out["additionalProperties"]
    if "const" in out:
        out["type"] = "string"
    if "enum" in out:
        out["enum"] = sorted(out["enum"])
    if "anyOf" in out:
        # {"anyOf": [X, null], "format": f} means the same as {"anyOf": [X + format, null]}
        shared = {k: out.pop(k) for k in ("format",) if k in out}
        out["anyOf"] = [o if o == {"type": "null"} else o | shared for o in out["anyOf"]]
    return out


def parameters(operation, spec):
    result = {}
    for p in operation.get("parameters", []):
        p = simplify(p, spec)
        schema = p["schema"]
        if not p.get("required") and "anyOf" in schema:
            (schema,) = [s for s in schema["anyOf"] if s != {"type": "null"}]
        result[(p["in"], p["name"].lower())] = (bool(p.get("required")), schema)
    return result


def operations(spec):
    return {(m, p): op for p, item in spec["paths"].items() for m, op in item.items()}


OPERATIONS = operations(CONTRACT)


def test_same_operations(app):
    assert operations(app.openapi()).keys() == OPERATIONS.keys()


@pytest.mark.parametrize("key", OPERATIONS, ids=" ".join)
def test_operation_matches(app, key):
    ours_spec = app.openapi()
    ours, theirs = operations(ours_spec)[key], OPERATIONS[key]
    for field in ("operationId", "x-permission", "x-callers", "x-dev-only", "tags"):
        assert ours.get(field) == theirs.get(field), field
    secured = theirs.get("security", CONTRACT["security"])
    assert ours.get("security", []) == secured
    assert parameters(ours, ours_spec) == parameters(theirs, CONTRACT)
    assert ours["responses"].keys() == theirs["responses"].keys()

    def content(holder, spec):
        return {kind: simplify(c["schema"], spec) for kind, c in holder.get("content", {}).items()}

    for status, response in theirs["responses"].items():
        response = (
            CONTRACT["components"]["responses"][response["$ref"].split("/")[-1]]
            if "$ref" in response
            else response
        )
        mine = ours["responses"][status]
        assert content(mine, ours_spec) == content(response, CONTRACT), status
        assert mine.get("headers", {}).keys() == response.get("headers", {}).keys(), status
    assert content(ours.get("requestBody", {}), ours_spec) == content(theirs.get("requestBody", {}), CONTRACT)


def test_role_matrix_matches_conventions():
    text = (CONTRACTS / "conventions.md").read_text(encoding="utf-8")
    header = [Role(r) for r in re.findall(r"`(\w+)`", re.search(r"^\| Permission \|.*$", text, re.M)[0])]
    for permission in Permission:
        row = re.search(rf"^\| `{re.escape(permission)}` \|(.*)\|$", text, re.M)[1]
        allowed = {role for role, cell in zip(header, row.split("|"), strict=True) if cell.strip() == "Yes"}
        assert allowed == {role for role in Role if permission in ROLE_PERMISSIONS[role]}, permission


async def test_role_table_matches_code(api):
    rows = await api.rows("SELECT role, permission FROM identity.role_permissions")
    assert {(r["role"], r["permission"]) for r in rows} == {(r, p) for r in Role for p in ROLE_PERMISSIONS[r]}


def test_migrations_give_the_contract_schema(new_database, tmp_path):
    migrated, reference = new_database(), new_database()
    settings = make_settings(migrated, tmp_path)
    migrate(settings)
    migrate(settings)  # again, as a second replica would
    with psycopg.connect(reference) as connection:
        connection.execute((CONTRACTS / "db/identity.sql").read_text(encoding="utf-8"))

    def dump(url):
        command = ["pg_dump", "--schema-only", "--no-owner", "--exclude-table=identity.alembic_version", url]
        out = subprocess.run(command, capture_output=True, text=True, check=True).stdout
        return [line for line in out.splitlines() if not line.startswith(("\\", "--"))]

    assert dump(migrated) == dump(reference)
