"""ADR-0005 §6 route matrix and pool-leakage gates.

Every /api/v1 route must either be public (listed in PUBLIC) or have a two-tenant probe in
PROBES: tenant B's credentials aimed at tenant A's data must see nothing and change nothing.
A new route without a probe fails `test_every_route_is_in_the_matrix`.
"""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, cast

import pytest
from conftest import PASSWORD, Org, api_operations, bearer, login, needs_db, unique_email
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

pytestmark = needs_db

PUBLIC = {("POST", "/api/v1/auth/login")}


@dataclass
class Pair:
    a: Org
    b: Org
    token_a: str
    token_b: str


@pytest.fixture
def pair(client: TestClient, make_org: Callable[..., Org]) -> Pair:
    a, b = make_org("Tenant A"), make_org("Tenant B")
    return Pair(a, b, login(client, a.owner_email), login(client, b.owner_email))


def a_members(client: TestClient, p: Pair) -> list[dict[str, object]]:
    r = client.get("/api/v1/members", headers=bearer(p.token_a))
    assert r.status_code == 200
    members: list[dict[str, object]] = r.json()
    return members


def probe_session(client: TestClient, p: Pair) -> None:
    body = client.get("/api/v1/auth/session", headers=bearer(p.token_b)).text
    assert str(p.a.id) not in body and p.a.owner_email not in body


def probe_logout(client: TestClient, p: Pair) -> None:
    assert client.post("/api/v1/auth/logout", headers=bearer(p.token_b)).status_code == 204
    assert client.get("/api/v1/auth/session", headers=bearer(p.token_a)).status_code == 200


def probe_organization(client: TestClient, p: Pair) -> None:
    r = client.get("/api/v1/organization", headers=bearer(p.token_b))
    assert r.json()["id"] == str(p.b.id)


def probe_list_members(client: TestClient, p: Pair) -> None:
    body = client.get("/api/v1/members", headers=bearer(p.token_b)).text
    assert p.a.owner_email not in body and str(p.a.owner_id) not in body


def probe_add_member(client: TestClient, p: Pair) -> None:
    before = a_members(client, p)
    email = unique_email()
    r = client.post(
        "/api/v1/members",
        headers=bearer(p.token_b),
        json={"email": email, "display_name": "x", "role": "owner", "password": PASSWORD},
    )
    assert r.status_code == 201  # lands in B, the caller's own tenant
    assert a_members(client, p) == before


def probe_update_member(client: TestClient, p: Pair) -> None:
    r = client.patch(
        f"/api/v1/members/{p.a.owner_id}", headers=bearer(p.token_b), json={"role": "viewer"}
    )
    assert r.status_code == 404
    assert [m["role"] for m in a_members(client, p)] == ["owner"]


def probe_remove_member(client: TestClient, p: Pair) -> None:
    assert (
        client.delete(f"/api/v1/members/{p.a.owner_id}", headers=bearer(p.token_b)).status_code
        == 404
    )
    assert len(a_members(client, p)) == 1


def probe_audit(client: TestClient, p: Pair) -> None:
    r = client.get("/api/v1/audit-events?limit=200", headers=bearer(p.token_b))
    body = r.text
    assert r.status_code == 200
    assert str(p.a.owner_id) not in body and p.a.owner_email not in body


# ---- M3: scope groups and assets. A's objects, attacked with B's (owner) token. ----


@dataclass
class AData:
    group: str
    entry: str
    asset: str


def a_data(client: TestClient, p: Pair) -> AData:
    h = bearer(p.token_a)
    g = client.post("/api/v1/scope-groups", headers=h, json={"name": "A scope"}).json()["id"]
    r = client.post(f"/api/v1/scope-groups/{g}/entries", headers=h, json={"value": "10.9.0.0/16"})
    entry = r.json()["entries"][0]["id"]
    r = client.post("/api/v1/assets", headers=h, json={"scope_group_id": g, "target": "10.9.0.5"})
    return AData(g, entry, r.json()["id"])


def a_group(client: TestClient, p: Pair, d: AData) -> dict[str, Any]:
    r = client.get(f"/api/v1/scope-groups/{d.group}", headers=bearer(p.token_a))
    assert r.status_code == 200
    group: dict[str, Any] = r.json()
    return group


def a_asset(client: TestClient, p: Pair, d: AData) -> dict[str, Any]:
    r = client.get(f"/api/v1/assets/{d.asset}", headers=bearer(p.token_a))
    assert r.status_code == 200
    asset: dict[str, Any] = r.json()
    return asset


def probe_list_groups(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    body = client.get("/api/v1/scope-groups", headers=bearer(p.token_b)).text
    assert d.group not in body and "10.9.0.0" not in body


def probe_create_group(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.post("/api/v1/scope-groups", headers=bearer(p.token_b), json={"name": "A scope"})
    assert r.status_code == 201  # the same name is fine: it lands in B, not A
    assert r.json()["id"] != d.group
    assert a_group(client, p, d)["name"] == "A scope"


def probe_get_group(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.get(f"/api/v1/scope-groups/{d.group}", headers=bearer(p.token_b))
    assert r.status_code == 404


def probe_update_group(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.patch(
        f"/api/v1/scope-groups/{d.group}", headers=bearer(p.token_b), json={"name": "pwned"}
    )
    assert r.status_code == 404
    assert a_group(client, p, d)["name"] == "A scope"


def probe_delete_group(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.delete(f"/api/v1/scope-groups/{d.group}", headers=bearer(p.token_b))
    assert r.status_code == 404
    a_group(client, p, d)


def probe_add_entry(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.post(
        f"/api/v1/scope-groups/{d.group}/entries",
        headers=bearer(p.token_b),
        json={"value": "198.51.100.0/24"},
    )
    assert r.status_code == 404
    assert len(a_group(client, p, d)["entries"]) == 1


def probe_remove_entry(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    # Also through B's own group with A's entry ID: the entry must stay unreachable.
    own = client.post("/api/v1/scope-groups", headers=bearer(p.token_b), json={"name": "b"})
    for g in (d.group, own.json()["id"]):
        r = client.delete(f"/api/v1/scope-groups/{g}/entries/{d.entry}", headers=bearer(p.token_b))
        assert r.status_code == 404
    assert len(a_group(client, p, d)["entries"]) == 1


def probe_authorize(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.post(
        f"/api/v1/scope-groups/{d.group}/authorization",
        headers=bearer(p.token_b),
        json={"confirm": True},
    )
    assert r.status_code == 404
    assert a_group(client, p, d)["authorization"]["status"] == "not_authorized"


def probe_revoke(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    client.post(
        f"/api/v1/scope-groups/{d.group}/authorization",
        headers=bearer(p.token_a),
        json={"confirm": True},
    )
    r = client.delete(f"/api/v1/scope-groups/{d.group}/authorization", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_group(client, p, d)["authorization"]["status"] == "authorized"


def probe_list_assets(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    for query in ("", "?status=all", f"?scope_group_id={d.group}", "?q=10.9"):
        r = client.get(f"/api/v1/assets{query}", headers=bearer(p.token_b))
        assert r.status_code == 200
        assert r.json()["total"] == 0 and d.asset not in r.text


def probe_create_asset(client: TestClient, p: Pair) -> None:
    """IDOR: B names A's scope group in the request body."""
    d = a_data(client, p)
    r = client.post(
        "/api/v1/assets",
        headers=bearer(p.token_b),
        json={"scope_group_id": d.group, "target": "10.9.0.6"},
    )
    assert r.status_code == 404
    r = client.get("/api/v1/assets?status=all", headers=bearer(p.token_a))
    assert r.json()["total"] == 1


def probe_get_asset(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    assert client.get(f"/api/v1/assets/{d.asset}", headers=bearer(p.token_b)).status_code == 404


def probe_update_asset(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.patch(f"/api/v1/assets/{d.asset}", headers=bearer(p.token_b), json={"name": "x"})
    assert r.status_code == 404
    assert a_asset(client, p, d)["name"] == ""


def probe_retire_asset(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.post(f"/api/v1/assets/{d.asset}/retire", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_asset(client, p, d)["status"] == "active"


def probe_reactivate_asset(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    client.post(f"/api/v1/assets/{d.asset}/retire", headers=bearer(p.token_a))
    r = client.post(f"/api/v1/assets/{d.asset}/reactivate", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_asset(client, p, d)["status"] == "retired"


def test_audit_target_filter_stays_in_tenant(client: TestClient, pair: Pair) -> None:
    d = a_data(client, pair)
    url = f"/api/v1/audit-events?target_type=asset&target_id={d.asset}"
    assert len(client.get(url, headers=bearer(pair.token_a)).json()["items"]) == 1
    r = client.get(url, headers=bearer(pair.token_b))
    assert r.status_code == 200 and r.json()["items"] == []


M3_PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/scope-groups"): probe_list_groups,
    ("POST", "/api/v1/scope-groups"): probe_create_group,
    ("GET", "/api/v1/scope-groups/{group_id}"): probe_get_group,
    ("PATCH", "/api/v1/scope-groups/{group_id}"): probe_update_group,
    ("DELETE", "/api/v1/scope-groups/{group_id}"): probe_delete_group,
    ("POST", "/api/v1/scope-groups/{group_id}/entries"): probe_add_entry,
    ("DELETE", "/api/v1/scope-groups/{group_id}/entries/{entry_id}"): probe_remove_entry,
    ("POST", "/api/v1/scope-groups/{group_id}/authorization"): probe_authorize,
    ("DELETE", "/api/v1/scope-groups/{group_id}/authorization"): probe_revoke,
    ("GET", "/api/v1/assets"): probe_list_assets,
    ("POST", "/api/v1/assets"): probe_create_asset,
    ("GET", "/api/v1/assets/{asset_id}"): probe_get_asset,
    ("PATCH", "/api/v1/assets/{asset_id}"): probe_update_asset,
    ("POST", "/api/v1/assets/{asset_id}/retire"): probe_retire_asset,
    ("POST", "/api/v1/assets/{asset_id}/reactivate"): probe_reactivate_asset,
}


@dataclass
class M4Data:
    group: str
    asset: str
    scan: str
    enrollment: str
    worker: str


def a_m4(client: TestClient, p: Pair) -> M4Data:
    """Tenant A with an authorized group, a queued scan, an unused enrollment and a worker."""
    d = a_data(client, p)
    h = bearer(p.token_a)
    r = client.post(
        f"/api/v1/scope-groups/{d.group}/authorization", headers=h, json={"confirm": True}
    )
    assert r.status_code == 200
    scan = client.post("/api/v1/scans", headers=h, json={"asset_ids": [d.asset]}).json()["id"]
    r = client.post(
        "/api/v1/workers/enrollments", headers=h, json={"scope_group_id": d.group, "name": "a-e"}
    )
    engine: Engine = cast(FastAPI, client.app).state.engine
    with engine.begin() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(p.a.id)})
        worker = c.execute(
            text(
                "INSERT INTO app.worker (tenant_id, scope_group_id, name) "
                "VALUES (:t, :g, 'a-worker') RETURNING id"
            ),
            {"t": p.a.id, "g": d.group},
        ).scalar_one()
    return M4Data(d.group, d.asset, scan, r.json()["id"], str(worker))


def a_get(client: TestClient, p: Pair, path: str) -> Any:
    r = client.get(path, headers=bearer(p.token_a))
    assert r.status_code == 200
    return r.json()


def probe_list_workers(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.get("/api/v1/workers", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json() == [] and d.worker not in r.text


def probe_revoke_worker(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.post(f"/api/v1/workers/{d.worker}/revoke", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_get(client, p, "/api/v1/workers")[0]["status"] == "active"


def probe_list_enrollments(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.get("/api/v1/workers/enrollments", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json() == [] and d.enrollment not in r.text


def probe_create_enrollment(client: TestClient, p: Pair) -> None:
    """IDOR: B names A's scope group."""
    d = a_m4(client, p)
    r = client.post(
        "/api/v1/workers/enrollments",
        headers=bearer(p.token_b),
        json={"scope_group_id": d.group, "name": "b-e"},
    )
    assert r.status_code == 404
    assert len(a_get(client, p, "/api/v1/workers/enrollments")) == 1


def probe_revoke_enrollment(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.delete(f"/api/v1/workers/enrollments/{d.enrollment}", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_get(client, p, "/api/v1/workers/enrollments")[0]["status"] == "pending"


def probe_list_scans(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.get("/api/v1/scans", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["total"] == 0 and d.scan not in r.text


def probe_create_scan(client: TestClient, p: Pair) -> None:
    """IDOR: B names A's asset."""
    d = a_m4(client, p)
    r = client.post("/api/v1/scans", headers=bearer(p.token_b), json={"asset_ids": [d.asset]})
    assert r.status_code == 404
    assert a_get(client, p, "/api/v1/scans")["total"] == 1


def probe_get_scan(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    assert client.get(f"/api/v1/scans/{d.scan}", headers=bearer(p.token_b)).status_code == 404


def probe_cancel_scan(client: TestClient, p: Pair) -> None:
    d = a_m4(client, p)
    r = client.post(f"/api/v1/scans/{d.scan}/cancel", headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_get(client, p, f"/api/v1/scans/{d.scan}")["state"] == "queued"


M4_PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/workers"): probe_list_workers,
    ("POST", "/api/v1/workers/{worker_id}/revoke"): probe_revoke_worker,
    ("GET", "/api/v1/workers/enrollments"): probe_list_enrollments,
    ("POST", "/api/v1/workers/enrollments"): probe_create_enrollment,
    ("DELETE", "/api/v1/workers/enrollments/{enrollment_id}"): probe_revoke_enrollment,
    ("GET", "/api/v1/scans"): probe_list_scans,
    ("POST", "/api/v1/scans"): probe_create_scan,
    ("GET", "/api/v1/scans/{scan_id}"): probe_get_scan,
    ("POST", "/api/v1/scans/{scan_id}/cancel"): probe_cancel_scan,
}


def a_m5(client: TestClient, p: Pair) -> tuple[M4Data, str]:
    """Tenant A with one evidence row and one service (as a completed discovery would leave)."""
    d = a_m4(client, p)
    engine: Engine = cast(FastAPI, client.app).state.engine
    with engine.begin() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(p.a.id)})
        evidence = c.execute(
            text(
                "INSERT INTO app.evidence (tenant_id, scan_id, asset_id, kind, address, port, "
                "data, observed_at, scanner_version) VALUES (:t, :s, :a, 'service', "
                "'10.0.0.1', 22, '{\"banner\": \"SSH-2.0-A\"}', now(), 't') RETURNING id"
            ),
            {"t": p.a.id, "s": d.scan, "a": d.asset},
        ).scalar_one()
        c.execute(
            text(
                "INSERT INTO app.service (tenant_id, asset_id, address, port, state, name, "
                "first_seen_at, last_seen_at, last_scan_id, last_evidence_id) VALUES "
                "(:t, :a, '10.0.0.1', 22, 'open', 'ssh', now(), now(), :s, :e)"
            ),
            {"t": p.a.id, "a": d.asset, "s": d.scan, "e": evidence},
        )
    return d, str(evidence)


def probe_list_services(client: TestClient, p: Pair) -> None:
    d, _ = a_m5(client, p)
    assert a_get(client, p, "/api/v1/services")["total"] == 1
    r = client.get("/api/v1/services", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["total"] == 0 and d.asset not in r.text
    r = client.get(f"/api/v1/services?asset_id={d.asset}", headers=bearer(p.token_b))
    assert r.json()["total"] == 0


def probe_get_evidence(client: TestClient, p: Pair) -> None:
    _, evidence = a_m5(client, p)
    assert client.get(f"/api/v1/evidence/{evidence}", headers=bearer(p.token_b)).status_code == 404


def probe_scan_evidence(client: TestClient, p: Pair) -> None:
    d, _ = a_m5(client, p)
    assert len(a_get(client, p, f"/api/v1/scans/{d.scan}/evidence")) == 1
    r = client.get(f"/api/v1/scans/{d.scan}/evidence", headers=bearer(p.token_b))
    assert r.status_code == 404


M5_PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/services"): probe_list_services,
    ("GET", "/api/v1/evidence/{evidence_id}"): probe_get_evidence,
    ("GET", "/api/v1/scans/{scan_id}/evidence"): probe_scan_evidence,
}


def a_finding(client: TestClient, p: Pair) -> str:
    """Tenant A with one open finding on its M5 service."""
    d, evidence = a_m5(client, p)
    engine: Engine = cast(FastAPI, client.app).state.engine
    with engine.begin() as c:
        c.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(p.a.id)})
        fid = c.execute(
            text(
                "INSERT INTO app.finding (tenant_id, asset_id, address, port, check_id, "
                "check_version, dedupe_key, title, category, severity, severity_score, "
                "severity_source, confidence, explanation, evidence_ids, risk_score, risk_band, "
                "risk_model, risk_factors, first_seen_at, last_seen_at) VALUES (:t, :a, "
                "'10.0.0.1', 22, 'probe.check', 't', 'probe', 'Tenant A secret finding', "
                "'exposure', 'high', 7.5, 't', 'confirmed', 'x', ARRAY[CAST(:e AS uuid)], 60, "
                "'high', 't', '{}', now(), now()) RETURNING id"
            ),
            {"t": p.a.id, "a": d.asset, "e": evidence},
        ).scalar_one()
    return str(fid)


def probe_list_findings(client: TestClient, p: Pair) -> None:
    a_finding(client, p)
    assert a_get(client, p, "/api/v1/findings")["total"] == 1
    r = client.get("/api/v1/findings?status=active", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["total"] == 0 and "secret" not in r.text


def probe_findings_summary(client: TestClient, p: Pair) -> None:
    a_finding(client, p)
    assert a_get(client, p, "/api/v1/findings/summary")["active"] == 1
    r = client.get("/api/v1/findings/summary", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["active"] == 0 and r.json()["top_assets"] == []


def probe_findings_export(client: TestClient, p: Pair) -> None:
    fid = a_finding(client, p)
    assert fid in client.get("/api/v1/findings/export.csv", headers=bearer(p.token_a)).text
    r = client.get("/api/v1/findings/export.csv", headers=bearer(p.token_b))
    assert r.status_code == 200 and fid not in r.text and "secret" not in r.text


def probe_get_finding(client: TestClient, p: Pair) -> None:
    fid = a_finding(client, p)
    assert client.get(f"/api/v1/findings/{fid}", headers=bearer(p.token_b)).status_code == 404


def probe_update_finding(client: TestClient, p: Pair) -> None:
    fid = a_finding(client, p)
    body = {"status": "closed_unverified", "reason": "cross-tenant"}
    r = client.patch(f"/api/v1/findings/{fid}", json=body, headers=bearer(p.token_b))
    assert r.status_code == 404
    assert a_get(client, p, f"/api/v1/findings/{fid}")["status"] == "open"


def probe_comment_finding(client: TestClient, p: Pair) -> None:
    fid = a_finding(client, p)
    r = client.post(
        f"/api/v1/findings/{fid}/comments", json={"text": "x"}, headers=bearer(p.token_b)
    )
    assert r.status_code == 404
    assert a_get(client, p, f"/api/v1/findings/{fid}")["events"] == []


def probe_reassess(client: TestClient, p: Pair) -> None:
    fid = a_finding(client, p)
    r = client.post("/api/v1/findings/reassess", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["new"] == 0
    assert a_get(client, p, f"/api/v1/findings/{fid}")["status"] == "open"


def probe_intel(path: str) -> Callable[[TestClient, Pair], None]:
    """Intelligence is global reference data: both tenants read the same, nothing tenant-owned."""

    def probe(client: TestClient, p: Pair) -> None:
        a_finding(client, p)
        r = client.get(path, headers=bearer(p.token_b))
        assert r.status_code in (200, 404) and "secret" not in r.text and str(p.a.id) not in r.text

    return probe


M7_PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/findings"): probe_list_findings,
    ("GET", "/api/v1/findings/summary"): probe_findings_summary,
    ("GET", "/api/v1/findings/export.csv"): probe_findings_export,
    ("GET", "/api/v1/findings/{finding_id}"): probe_get_finding,
    ("PATCH", "/api/v1/findings/{finding_id}"): probe_update_finding,
    ("POST", "/api/v1/findings/{finding_id}/comments"): probe_comment_finding,
    ("POST", "/api/v1/findings/reassess"): probe_reassess,
    ("GET", "/api/v1/intel/sources"): probe_intel("/api/v1/intel/sources"),
    ("GET", "/api/v1/intel/cves"): probe_intel("/api/v1/intel/cves"),
    ("GET", "/api/v1/intel/cves/{cve_id}"): probe_intel("/api/v1/intel/cves/CVE-2024-6387"),
}

# ---- M9: scanner integrations, profiles, schedules, compliance, reports, scan compare ----


def _a_integration(client: TestClient, p: Pair) -> str:
    r = client.post(
        "/api/v1/integrations",
        headers=bearer(p.token_a),
        json={"engine": "openvas", "name": "A OpenVAS", "endpoint_url": "https://openvas.a.test"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def _a_profile(client: TestClient, p: Pair) -> str:
    r = client.post(
        "/api/v1/scan-profiles",
        headers=bearer(p.token_a),
        json={"name": "A Profile", "engine": "openvas", "intensity": "safe"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def _a_schedule(client: TestClient, p: Pair) -> str:
    d = a_data(client, p)
    client.post(
        f"/api/v1/scope-groups/{d.group}/authorization",
        headers=bearer(p.token_a),
        json={"statement": "authorized"},
    )
    r = client.post(
        "/api/v1/scan-schedules",
        headers=bearer(p.token_a),
        json={
            "name": "A Schedule",
            "asset_ids": [d.asset],
            "engine": "builtin",
            "cron_expression": "0 2 * * 1",
        },
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def _a_assessment(client: TestClient, p: Pair) -> str:
    arf = (
        '<?xml version="1.0"?><Benchmark><title>A CIS</title>'
        '<TestResult><rule-result idref="r1"><result>pass</result></rule-result>'
        "</TestResult></Benchmark>"
    )
    r = client.post(
        "/api/v1/compliance/import-arf",
        headers=bearer(p.token_a),
        json={"target_host": "10.9.0.5", "arf_xml": arf},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def _a_report(client: TestClient, p: Pair) -> str:
    r = client.post(
        "/api/v1/reports",
        headers=bearer(p.token_a),
        json={"report_type": "executive_summary", "title": "A Report"},
    )
    assert r.status_code == 201, r.text
    return str(r.json()["id"])


def probe_catalog(client: TestClient, p: Pair) -> None:
    r = client.get("/api/v1/integrations/catalog", headers=bearer(p.token_b))
    assert r.status_code == 200 and str(p.a.id) not in r.text


def probe_list_integrations(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    r = client.get("/api/v1/integrations", headers=bearer(p.token_b))
    assert r.status_code == 200 and iid not in r.text


def probe_create_integration(client: TestClient, p: Pair) -> None:
    r = client.post(
        "/api/v1/integrations",
        headers=bearer(p.token_b),
        json={"engine": "nuclei", "name": "B Nuclei"},
    )
    assert r.status_code == 201
    assert "B Nuclei" not in client.get("/api/v1/integrations", headers=bearer(p.token_a)).text


def probe_get_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    assert client.get(f"/api/v1/integrations/{iid}", headers=bearer(p.token_b)).status_code == 404


def probe_patch_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    r = client.patch(
        f"/api/v1/integrations/{iid}", headers=bearer(p.token_b), json={"name": "hijack"}
    )
    assert r.status_code == 404


def probe_delete_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    assert (
        client.delete(f"/api/v1/integrations/{iid}", headers=bearer(p.token_b)).status_code == 404
    )


def probe_health_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    assert (
        client.post(f"/api/v1/integrations/{iid}/health", headers=bearer(p.token_b)).status_code
        == 404
    )


def probe_run_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    d = a_data(client, p)
    r = client.post(
        f"/api/v1/integrations/{iid}/run",
        headers=bearer(p.token_b),
        json={"asset_ids": [d.asset]},
    )
    assert r.status_code == 404


def probe_import_integration(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    d = a_data(client, p)
    r = client.post(
        f"/api/v1/integrations/{iid}/import",
        headers=bearer(p.token_b),
        json={"asset_ids": [d.asset], "format": "nuclei_jsonl", "content": "{}"},
    )
    assert r.status_code == 404


def probe_push_defectdojo(client: TestClient, p: Pair) -> None:
    iid = _a_integration(client, p)
    r = client.post(f"/api/v1/integrations/{iid}/push-defectdojo", headers=bearer(p.token_b))
    assert r.status_code == 404


def probe_list_profiles(client: TestClient, p: Pair) -> None:
    pid = _a_profile(client, p)
    r = client.get("/api/v1/scan-profiles", headers=bearer(p.token_b))
    assert r.status_code == 200 and pid not in r.text


def probe_create_profile(client: TestClient, p: Pair) -> None:
    r = client.post(
        "/api/v1/scan-profiles",
        headers=bearer(p.token_b),
        json={"name": "B Profile", "engine": "builtin"},
    )
    assert r.status_code == 201
    assert "B Profile" not in client.get("/api/v1/scan-profiles", headers=bearer(p.token_a)).text


def probe_patch_profile(client: TestClient, p: Pair) -> None:
    pid = _a_profile(client, p)
    r = client.patch(
        f"/api/v1/scan-profiles/{pid}", headers=bearer(p.token_b), json={"name": "hijack"}
    )
    assert r.status_code == 404


def probe_delete_profile(client: TestClient, p: Pair) -> None:
    pid = _a_profile(client, p)
    assert (
        client.delete(f"/api/v1/scan-profiles/{pid}", headers=bearer(p.token_b)).status_code == 404
    )


def probe_list_schedules(client: TestClient, p: Pair) -> None:
    sid = _a_schedule(client, p)
    r = client.get("/api/v1/scan-schedules", headers=bearer(p.token_b))
    assert r.status_code == 200 and sid not in r.text


def probe_create_schedule(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    r = client.post(
        "/api/v1/scan-schedules",
        headers=bearer(p.token_b),
        json={"name": "B", "asset_ids": [d.asset], "cron_expression": "0 2 * * 1"},
    )
    assert r.status_code == 404


def probe_patch_schedule(client: TestClient, p: Pair) -> None:
    sid = _a_schedule(client, p)
    r = client.patch(
        f"/api/v1/scan-schedules/{sid}", headers=bearer(p.token_b), json={"enabled": False}
    )
    assert r.status_code == 404


def probe_delete_schedule(client: TestClient, p: Pair) -> None:
    sid = _a_schedule(client, p)
    assert (
        client.delete(f"/api/v1/scan-schedules/{sid}", headers=bearer(p.token_b)).status_code == 404
    )


def probe_compliance_summary(client: TestClient, p: Pair) -> None:
    _a_assessment(client, p)
    r = client.get("/api/v1/compliance/summary", headers=bearer(p.token_b))
    assert r.status_code == 200 and r.json()["total_assessments"] == 0


def probe_compliance_list(client: TestClient, p: Pair) -> None:
    aid = _a_assessment(client, p)
    r = client.get("/api/v1/compliance/assessments", headers=bearer(p.token_b))
    assert r.status_code == 200 and aid not in r.text


def probe_compliance_get(client: TestClient, p: Pair) -> None:
    aid = _a_assessment(client, p)
    assert (
        client.get(f"/api/v1/compliance/assessments/{aid}", headers=bearer(p.token_b)).status_code
        == 404
    )


def probe_compliance_import(client: TestClient, p: Pair) -> None:
    d = a_data(client, p)
    arf = '<?xml version="1.0"?><Benchmark><title>B</title><TestResult/></Benchmark>'
    r = client.post(
        "/api/v1/compliance/import-arf",
        headers=bearer(p.token_b),
        json={"asset_id": d.asset, "target_host": "10.9.0.5", "arf_xml": arf},
    )
    assert r.status_code == 404


def probe_list_reports(client: TestClient, p: Pair) -> None:
    rid = _a_report(client, p)
    r = client.get("/api/v1/reports", headers=bearer(p.token_b))
    assert r.status_code == 200 and rid not in r.text


def probe_create_report(client: TestClient, p: Pair) -> None:
    r = client.post(
        "/api/v1/reports",
        headers=bearer(p.token_b),
        json={"report_type": "executive_summary", "title": "B Report"},
    )
    assert r.status_code == 201
    assert "B Report" not in client.get("/api/v1/reports", headers=bearer(p.token_a)).text


def probe_get_report(client: TestClient, p: Pair) -> None:
    rid = _a_report(client, p)
    assert client.get(f"/api/v1/reports/{rid}", headers=bearer(p.token_b)).status_code == 404


def probe_export_report(client: TestClient, p: Pair) -> None:
    rid = _a_report(client, p)
    assert (
        client.get(
            f"/api/v1/reports/{rid}/export?format=pdf", headers=bearer(p.token_b)
        ).status_code
        == 404
    )


def probe_compare_scans(client: TestClient, p: Pair) -> None:
    fake = "00000000-0000-0000-0000-000000000000"
    assert (
        client.get(f"/api/v1/scans/{fake}/compare/{fake}", headers=bearer(p.token_b)).status_code
        == 404
    )


M9_PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/integrations/catalog"): probe_catalog,
    ("GET", "/api/v1/integrations"): probe_list_integrations,
    ("POST", "/api/v1/integrations"): probe_create_integration,
    ("GET", "/api/v1/integrations/{integration_id}"): probe_get_integration,
    ("PATCH", "/api/v1/integrations/{integration_id}"): probe_patch_integration,
    ("DELETE", "/api/v1/integrations/{integration_id}"): probe_delete_integration,
    ("POST", "/api/v1/integrations/{integration_id}/health"): probe_health_integration,
    ("POST", "/api/v1/integrations/{integration_id}/run"): probe_run_integration,
    ("POST", "/api/v1/integrations/{integration_id}/import"): probe_import_integration,
    ("POST", "/api/v1/integrations/{integration_id}/push-defectdojo"): probe_push_defectdojo,
    ("GET", "/api/v1/scan-profiles"): probe_list_profiles,
    ("POST", "/api/v1/scan-profiles"): probe_create_profile,
    ("PATCH", "/api/v1/scan-profiles/{profile_id}"): probe_patch_profile,
    ("DELETE", "/api/v1/scan-profiles/{profile_id}"): probe_delete_profile,
    ("GET", "/api/v1/scan-schedules"): probe_list_schedules,
    ("POST", "/api/v1/scan-schedules"): probe_create_schedule,
    ("PATCH", "/api/v1/scan-schedules/{schedule_id}"): probe_patch_schedule,
    ("DELETE", "/api/v1/scan-schedules/{schedule_id}"): probe_delete_schedule,
    ("GET", "/api/v1/compliance/summary"): probe_compliance_summary,
    ("GET", "/api/v1/compliance/assessments"): probe_compliance_list,
    ("GET", "/api/v1/compliance/assessments/{assessment_id}"): probe_compliance_get,
    ("POST", "/api/v1/compliance/import-arf"): probe_compliance_import,
    ("GET", "/api/v1/reports"): probe_list_reports,
    ("POST", "/api/v1/reports"): probe_create_report,
    ("GET", "/api/v1/reports/{report_id}"): probe_get_report,
    ("GET", "/api/v1/reports/{report_id}/export"): probe_export_report,
    ("GET", "/api/v1/scans/{scan_id}/compare/{other_scan_id}"): probe_compare_scans,
}

PROBES: dict[tuple[str, str], Callable[[TestClient, Pair], None]] = {
    ("GET", "/api/v1/auth/session"): probe_session,
    ("POST", "/api/v1/auth/logout"): probe_logout,
    ("GET", "/api/v1/organization"): probe_organization,
    ("GET", "/api/v1/members"): probe_list_members,
    ("POST", "/api/v1/members"): probe_add_member,
    ("PATCH", "/api/v1/members/{user_id}"): probe_update_member,
    ("DELETE", "/api/v1/members/{user_id}"): probe_remove_member,
    ("GET", "/api/v1/audit-events"): probe_audit,
    **M3_PROBES,
    **M4_PROBES,
    **M5_PROBES,
    **M7_PROBES,
    **M9_PROBES,
}


def test_every_route_is_in_the_matrix(client: TestClient) -> None:
    assert api_operations(client.app) == set(PROBES) | PUBLIC  # type: ignore[arg-type]


@pytest.mark.parametrize("route", sorted(PROBES), ids=lambda r: f"{r[0]} {r[1]}")
def test_cross_tenant_probe(client: TestClient, pair: Pair, route: tuple[str, str]) -> None:
    PROBES[route](client, pair)


def test_concurrent_requests_never_see_the_other_tenant(client: TestClient, pair: Pair) -> None:
    """Interleave both tenants across the pool; transaction-local context must never leak."""
    jobs = [(pair.token_a, pair.a), (pair.token_b, pair.b)] * 40

    def call(job: tuple[str, Org]) -> tuple[Org, str, str]:
        token, org = job
        org_body = client.get("/api/v1/organization", headers=bearer(token)).text
        members_body = client.get("/api/v1/members", headers=bearer(token)).text
        return org, org_body, members_body

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(call, jobs))
    for org, org_body, members_body in results:
        other = pair.b if org is pair.a else pair.a
        assert str(org.id) in org_body and str(other.id) not in org_body
        assert org.owner_email in members_body and other.owner_email not in members_body
