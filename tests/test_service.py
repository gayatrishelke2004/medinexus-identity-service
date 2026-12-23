"""Correlation IDs, errors, health and events."""

import json
import logging
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from conftest import ADMIN, assert_problem, client_for, make_settings
from jsonschema import Draft202012Validator, FormatChecker

from app.main import create_app
from app.outbox import LocalDelivery, publish_batch, to_message
from app.telemetry import JsonFormatter

EVENT_SCHEMA = json.loads(
    (Path(__file__).parent.parent / "contracts/events/audit.recorded.schema.json").read_text(encoding="utf-8")
)


async def test_correlation_id(api):
    sent = str(uuid4())
    response = await api.client.get("/health", headers={"X-Correlation-ID": sent})
    assert response.headers["X-Correlation-ID"] == sent
    first = await api.client.get("/health", headers={"X-Correlation-ID": "nonsense"})
    second = await api.client.get("/health")
    assert len({"nonsense", first.headers["X-Correlation-ID"], second.headers["X-Correlation-ID"]}) == 3


async def test_other_errors_are_problems(api):
    assert_problem(await api.client.get("/nothing"), 404, "not_found")
    assert_problem(await api.client.delete("/api/v1/me"), 405, "method_not_allowed")
    headers = await api.auth() | {"Content-Type": "application/json"}
    assert_problem(
        await api.client.post("/api/v1/users", content="{", headers=headers), 422, "validation_error"
    )


async def test_unexpected_error_hides_the_cause(api, app, monkeypatch):
    async def broken(_):
        raise RuntimeError("password=hunter2")

    monkeypatch.setattr(app.state.users, "sign_in", broken)
    response = await api.client.get("/api/v1/me", headers=await api.auth())
    assert_problem(response, 500, "internal_error")
    assert "hunter2" not in response.text


async def test_health_and_ready(api):
    assert (await api.client.get("/health")).json() == {
        "status": "ok",
        "service": "identity",
        "version": "1.0.0",
        "checks": {},
    }
    ready = await api.client.get("/ready")
    assert (ready.status_code, ready.json()["checks"]) == (200, {"database": "ok"})


@pytest.mark.parametrize("url", ["postgresql://u:p@localhost:1/x", None])
async def test_database_down(settings, tmp_path, url):
    """No server at all, and a server that refuses the connection."""
    url = url or settings.database_url.rsplit("/", 1)[0] + "/missing_database"
    app = create_app(make_settings(url, tmp_path))
    async with client_for(app) as client:
        assert (await client.get("/health")).status_code == 200
        ready = await client.get("/ready")
        assert (ready.status_code, ready.json()["status"]) == (503, "unavailable")
        body = {"user_id": str(ADMIN), "email": "a@example.com", "display_name": "A", "role": "clinician"}
        token = (await client.post("/api/v1/dev/token", json=body)).json()["access_token"]
        response = await client.get("/api/v1/me", headers={"Authorization": f"Bearer {token}"})
        assert_problem(response, 503, "unavailable")
        assert int(response.headers["Retry-After"]) > 0
    await app.state.engine.dispose()


async def make_events(api):
    correlation = str(uuid4())
    trace = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    headers = {"X-Correlation-ID": correlation, "traceparent": trace}
    await api.client.get("/api/v1/me", headers=await api.auth() | headers)
    await api.client.get("/api/v1/users", headers=await api.auth("clinician", uuid4()) | headers)
    return correlation, trace


async def test_events_match_the_contract(api):
    correlation, trace = await make_events(api)
    events = await api.events()
    assert len(events) == 2
    for event in events:
        Draft202012Validator(EVENT_SCHEMA, format_checker=FormatChecker()).validate(event)
        assert (event["correlationid"], event["traceparent"]) == (correlation, trace)
    message = to_message(events[0])
    assert (message.message_id, message.subject) == (events[0]["id"], "audit.recorded")
    assert message.correlation_id == correlation
    assert json.loads(b"".join(message.body)) == events[0]


class FakeBus:
    def __init__(self):
        self.sent, self.refuse = [], set()

    async def send(self, topic, event):
        if event["id"] in self.refuse:
            raise ConnectionError
        self.sent.append((topic, event["id"]))

    async def close(self): ...


async def test_service_bus_relay(api, app):
    await make_events(api)
    first, second = [e["id"] for e in await api.events()]
    bus = FakeBus()
    bus.refuse = {first}
    assert await publish_batch(app.state.sessions, bus) == (0, False)
    # The failed event moves behind the others, so it cannot hold them up.
    assert await publish_batch(app.state.sessions, bus) == (1, False)
    assert bus.sent == [("audit.recorded", second)]
    bus.refuse = set()
    assert await publish_batch(app.state.sessions, bus) == (1, True)
    assert await publish_batch(app.state.sessions, bus) == (0, True)
    assert len(bus.sent) == 2


@pytest.fixture
async def local(api, app):
    """Local delivery to an imitation of Audit that gives the prepared answers, then 202."""
    answers, requests = [], []

    def audit(request):
        requests.append(request)
        return httpx.Response(answers.pop(0) if answers else 202)

    async with httpx.AsyncClient(transport=httpx.MockTransport(audit)) as client:
        delivery = LocalDelivery(app.state.sessions, client, "http://audit", lambda: "service-token")
        delivery.answers, delivery.requests = answers, requests
        yield delivery


async def test_local_delivery(api, local):
    correlation, _ = await make_events(api)
    assert await local.deliver() == 2
    assert await local.deliver() == 0
    request = local.requests[0]
    assert str(request.url) == "http://audit/api/v1/dev/events"
    assert request.headers["Authorization"] == "Bearer service-token"
    assert request.headers["X-Correlation-ID"] == correlation
    assert request.headers["Content-Type"] == "application/cloudevents+json"


async def test_local_delivery_gives_up(api, local):
    await make_events(api)
    local.answers += [422, 503]
    assert await local.deliver() == 0
    assert await local.deliver() == 0
    assert len(local.requests) == 2  # one refused for good, one waiting
    for _ in range(6):
        local._not_before.clear()
        local.answers[:] = [503]
        await local.deliver()
    assert len(local.requests) == 6  # five attempts for the second event
    local.answers.clear()
    await local.start()  # a restart tries again
    assert await local.deliver() == 2


async def test_local_delivery_without_audit(api, app, caplog):
    await make_events(api)
    delivery = LocalDelivery(app.state.sessions, None, None, lambda: "")
    await delivery.start()
    assert "no audit entry" in caplog.text
    assert await delivery.deliver() == 2


def test_event_target(tmp_path):
    settings = make_settings(
        "postgresql://x/y", tmp_path, dev_event_targets="document=http://a:1, audit=http://localhost:8006/"
    )
    assert settings.event_target("audit") == "http://localhost:8006"
    assert settings.event_target("knowledge") is None


async def test_logs_hold_no_names_or_tokens(api, caplog):
    headers = await api.auth()
    with caplog.at_level(logging.INFO):
        await api.client.get("/api/v1/users?q=Meera", headers=headers)
    lines = [json.loads(JsonFormatter().format(r)) for r in caplog.records]
    (request,) = [line for line in lines if line["logger"] == "app.access"][-1:]
    assert (request["path"], request["status"]) == ("/api/v1/users", 200)
    assert "Meera" not in str(lines)
    assert headers["Authorization"][7:] not in str(lines)


def test_service_token_command(settings, monkeypatch, capsys):
    from app import dev_service_token

    monkeypatch.setattr(dev_service_token, "get_settings", lambda: settings)
    monkeypatch.setattr("sys.argv", ["dev_service_token", "workflow"])
    dev_service_token.main()
    out, err = capsys.readouterr()
    claims = jwt.decode(out.strip(), options={"verify_signature": False})
    assert claims["azp"] == "dev-workflow"
    assert "workflow=dev-workflow" in err
