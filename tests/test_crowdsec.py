import json

import httpx
import pytest

from app import crowdsec

# required fields per crowdsec/pkg/models/localapi_swagger.yaml
ALERT_REQ = {"scenario", "scenario_hash", "scenario_version", "message", "events_count", "start_at", "stop_at",
             "capacity", "leakspeed", "simulated", "events", "source"}
DEC_REQ = {"origin", "type", "scope", "value", "duration", "scenario"}


class FakeLapi:
    def __init__(self):
        self.logins, self.posted, self.queries, self.expire_next = 0, [], [], False

    def handler(self, req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/watchers/login":
            if len(req.headers.get("user-agent", "").split("/")) != 2:   # like the real LAPI
                return httpx.Response(401, json={"message": "incorrect Username or Password"})
            body = json.loads(req.content)
            if body["password"] != "pw":
                return httpx.Response(401, json={"message": "incorrect Username or Password"})
            self.logins += 1
            return httpx.Response(200, json={"code": 200, "expire": "2999-01-01T00:00:00Z", "token": f"t{self.logins}"})
        if self.expire_next:  # token invalid on the server side (e.g. LAPI restarted)
            self.expire_next = False
            return httpx.Response(401, json={"message": "Token is expired"})
        if req.method == "POST" and req.url.path == "/v1/alerts":
            self.posted.append(json.loads(req.content))
            return httpx.Response(201, json=["7"])
        if req.method == "GET" and req.url.path == "/v1/alerts":
            self.queries.append(dict(req.url.params))
            return httpx.Response(200, json=[
                {"id": 1, "created_at": "2026-12-03T10:00:00Z", "machine_id": "nginx", "scenario": "x",
                 "source": {"scope": "Ip", "value": "203.0.113.1", "cn": "NL"},
                 "decisions": [{"id": 5, "type": "ban", "origin": "crowdsec", "duration": "3h0m0s", "value": "203.0.113.1"}]},
                {"id": 2, "created_at": "2026-12-03T11:00:00Z", "machine_id": "proxavium-gui", "scenario": "y",
                 "source": {"scope": "Ip", "value": "192.0.2.1"},
                 "decisions": [{"id": 6, "type": "ban", "origin": "cscli", "duration": "-1m0s", "value": "192.0.2.1"}]}])
        if req.url.path.startswith("/v1/allowlists/check/"):
            return httpx.Response(404, json={"message": "not found"})  # older LAPI without allowlists
        return httpx.Response(404)


@pytest.fixture()
def lapi(db, monkeypatch):
    fake = FakeLapi()
    real_client = crowdsec._client
    monkeypatch.setattr(crowdsec, "_client", lambda cfg: httpx.Client(
        base_url=cfg["url"] + "/v1", transport=httpx.MockTransport(fake.handler),
        headers=real_client(cfg).headers))   # real Proxavium headers, including User-Agent
    crowdsec._tokens.clear()
    crowdsec.save_config(db, "http://lapi:8080", "proxavium-gui", "pw", True)
    db.flush()
    return fake


@pytest.mark.parametrize("value,expected", [
    ("203.0.113.7", ("Ip", "203.0.113.7")), ("198.51.100.0/24", ("Range", "198.51.100.0/24")),
    ("198.51.100.9/24", ("Range", "198.51.100.0/24")), ("203.0.113.7/32", ("Ip", "203.0.113.7")),
    ("2001:db8::/48", ("Range", "2001:db8::/48"))])
def test_normalize_target(value, expected):
    assert crowdsec.normalize_target(value) == expected


@pytest.mark.parametrize("value", ["kein.ip", "0.0.0.0/0", "10.0.0.0/7", "::/16"])
def test_normalize_target_rejects(value):
    with pytest.raises(crowdsec.LapiError):
        crowdsec.normalize_target(value)


def test_duration_days_become_hours():
    assert crowdsec.normalize_duration("7d") == "168h"
    assert crowdsec.normalize_duration("1d6h") == "30h"
    with pytest.raises(crowdsec.LapiError):
        crowdsec.normalize_duration("0h")


def test_add_decision_like_cscli(db, lapi):
    r = crowdsec.add_decision(db, "198.51.100.0/24", "4h", "", "ban", "admin")
    (alert,) = lapi.posted[0]
    assert ALERT_REQ <= alert.keys() and {"scope", "value"} <= alert["source"].keys()
    (dec,) = alert["decisions"]
    assert DEC_REQ <= dec.keys()
    assert (dec["scope"], dec["value"], dec["origin"], dec["duration"]) == ("Range", "198.51.100.0/24", "cscli", "4h")
    assert r["reason"] == "manual 'ban' from Proxavium (admin)"


def test_list_hides_capi_and_marks_state(db, lapi):
    alerts = crowdsec.list_alerts(db, since="24h", active_only=True)
    assert lapi.queries[-1]["include_capi"] == "false" and lapi.queries[-1]["has_active_decision"] == "true"
    assert [a["source"]["value"] for a in alerts] == ["192.0.2.1", "203.0.113.1"]   # newest first
    assert alerts[0]["manual"] and not alerts[0]["active"] and alerts[1]["active"]


def test_relogin_after_server_side_expiry(db, lapi):
    crowdsec.list_alerts(db)
    lapi.expire_next = True
    crowdsec.list_alerts(db)
    assert lapi.logins == 2


def test_wrong_password_gives_clear_error(db, lapi):
    crowdsec.save_config(db, "http://lapi:8080", "proxavium-gui", "falsch", True)
    with pytest.raises(crowdsec.LapiError, match="Anmeldung an der LAPI fehlgeschlagen") as e:
        crowdsec.test_connection(db)
    assert e.value.status == 400   # not 401 - the GUI would interpret that as "signed out"
