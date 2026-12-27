import pytest
from fastapi.testclient import TestClient
from app.main import app as fastapi_app

client = TestClient(fastapi_app)

def test_health_endpoint():
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "SENTINEL AI"

def test_dashboard_summary_endpoint():
    response = client.get("/api/dashboard/summary")
    assert response.status_code == 200
    data = response.json()
    assert "total_events" in data
    assert "severity_distribution" in data

def test_scenarios_listing():
    response = client.get("/api/scenarios")
    assert response.status_code == 200
    data = response.json()
    assert len(data) >= 5

def test_scenario_loading_and_investigation_flow():
    # 1. Load Scenario 1 (SSH Brute Force)
    load_resp = client.post("/api/scenarios/load/scenario_1")
    assert load_resp.status_code == 200
    load_data = load_resp.json()
    assert load_data["status"] == "success"
    assert load_data["result"]["events_ingested"] == 14
    assert load_data["result"]["alerts_generated"] > 0

    # Select the alert from this import, independent of API ordering or ML scores.
    ids = {item["alert_id"] for item in load_data["result"]["alerts_summary"]}
    alerts_resp = client.get("/api/alerts")
    assert alerts_resp.status_code == 200
    alerts = {a["rule_id"]: a for a in alerts_resp.json() if a["alert_id"] in ids}
    assert alerts["RULE-SSH-BRUTEFORCE"]["relevant_fields"]["failed_count"] == 11
    target_alert = alerts["RULE-SUSP-AUTH-SUCCESS"]
    assert target_alert["relevant_fields"]["username"] == "ubuntu"
    assert target_alert["relevant_fields"]["prior_failed_count"] == 4

    # 3. Start Investigation via LangGraph
    inv_resp = client.post("/api/investigations/start", json={"alert_id": target_alert["alert_id"]})
    assert inv_resp.status_code == 200
    inv_data = inv_resp.json()
    inv_id = inv_data["investigation_id"]
    assert inv_data["status"] == "COMPLETED"
    assert inv_data["report_generated"] is True

    # 4. Check Trace endpoint
    trace_resp = client.get(f"/api/investigations/{inv_id}/trace")
    assert trace_resp.status_code == 200
    assert len(trace_resp.json()["traces"]) >= 6

    # 5. Check Report endpoint
    report_resp = client.get(f"/api/investigations/{inv_id}/report")
    assert report_resp.status_code == 200
    rep = report_resp.json()
    assert "executive_summary" in rep
    assert "mitre_attack_mappings" in rep

    pdf = client.get(f"/api/investigations/{inv_id}/report/pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
    assert pdf.content.rstrip().endswith(b"%%EOF")


@pytest.mark.parametrize(("scenario", "events", "expected_rule"), [
    ("scenario_2", 9, "RULE-WIN-4625-BURST"),
    ("scenario_3", 3, "RULE-ACCOUNT-CREATION"),
    ("scenario_4", 10, "RULE-SUSP-NETWORK"),
    ("scenario_5", 9, None),
    ("scenario_6", 16, "RULE-SUSP-NETWORK"),
])
def test_sample_imports(scenario, events, expected_rule):
    response = client.post(f"/api/scenarios/load/{scenario}")
    assert response.status_code == 200
    result = response.json()["result"]
    assert result["events_ingested"] == events
    if expected_rule is None:
        # The benign sample can still produce a statistical outlier.
        assert result["rule_alerts_count"] == 0
        return
    rules = set()
    for alert in result["alerts_summary"]:
        detail = client.get(f"/api/alerts/{alert['alert_id']}")
        assert detail.status_code == 200
        rules.add(detail.json()["rule_id"])
    assert expected_rule in rules
    if scenario == "scenario_2":
        assert "RULE-SSH-BRUTEFORCE" not in rules
