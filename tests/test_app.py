import re
from unittest.mock import patch
from flask import Flask
from prometheus_client import CollectorRegistry
from prometheus_flask_exporter import PrometheusMetrics
from app.app import app, metrics


def test_home():
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert b"ABC Free Consultants" in response.data
    assert b"Zero-Cost" in response.data
    assert b"Services" in response.data


def test_health():
    client = app.test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "healthy"
    assert response.json["service"] == "devsecops-platform"
    assert "database" in response.json


def test_static_assets():
    client = app.test_client()
    css_res = client.get("/static/css/style.css")
    assert css_res.status_code == 200
    assert b"ABC Free Consultants" in css_res.data

    js_res = client.get("/static/js/main.js")
    assert js_res.status_code == 200
    assert b"ABC Free Consultants" in js_res.data


def test_metrics():
    client = app.test_client()
    response = client.get("/metrics")
    assert response.status_code == 200
    assert b"flask_http_request_total" in response.data


def _extract_duration_count_series(metrics_text):
    """Parse flask_http_request_duration_seconds_count lines into {labels_str: float_val}."""
    series = {}
    for line in metrics_text.splitlines():
        match = re.match(r"^flask_http_request_duration_seconds_count\{([^}]*)\}\s+([0-9eE.+\-]+)$", line)
        if match:
            series[match.group(1)] = float(match.group(2))
    return series


def test_metrics_groups_by_endpoint_for_real_app():
    """Verify real app uses group_by='endpoint' so unknown 404s and dynamic IDs stay bounded."""
    assert metrics.group_by == "endpoint"
    client = app.test_client()

    fake_gh = {
        "run": {"status": "completed", "conclusion": "success", "id": 123456, "head_branch": "main", "head_sha": "abcdef123"},
        "deploy_step": {"status": "PASSED"}
    }
    fake_trivy = {"status": "PASSED", "summary_statement": "0 HIGH / CRITICAL vulnerabilities"}
    fake_git = {"branch": "main", "commit_hash": "abcdef1", "commit_message": "test"}

    with patch("app.platform_routes.platform_service.get_real_github_pipeline_data", return_value=fake_gh), \
         patch("app.platform_routes.platform_service.get_trivy_security_status", return_value=fake_trivy), \
         patch("app.platform_routes.platform_service.get_git_metadata", return_value=fake_git):
        # Prime the expected endpoint/status series so post-warmup growth can be verified strictly
        assert client.get("/nonexistent-warmup-path").status_code == 404
        assert client.get("/api/platform/projects/proj-abc-demo").status_code == 200
        assert client.get("/api/platform/projects/missing-warmup-id").status_code == 404

        before_text = client.get("/metrics").get_data(as_text=True)
        before_series = _extract_duration_count_series(before_text)
        before_bucket_lines = sum(
            1 for line in before_text.splitlines()
            if line.startswith("flask_http_request_duration_seconds_bucket{")
        )

        unknown_key = 'endpoint="None",method="GET",status="404"'
        proj_200_key = 'endpoint="platform.get_project_details",method="GET",status="200"'
        proj_404_key = 'endpoint="platform.get_project_details",method="GET",status="404"'
        assert unknown_key in before_series
        assert proj_200_key in before_series
        assert proj_404_key in before_series

        # Exercise many distinct unknown URLs (404) and distinct parameterized project IDs
        for idx in range(25):
            res = client.get(f"/unknown-cardinality-probe-{idx}")
            assert res.status_code == 404

        for idx in range(10):
            res = client.get(f"/api/platform/projects/nonexistent-project-{idx}")
            assert res.status_code == 404

        assert client.get("/api/platform/projects/proj-abc-demo").status_code == 200

        after_text = client.get("/metrics").get_data(as_text=True)
        after_series = _extract_duration_count_series(after_text)
        after_bucket_lines = sum(
            1 for line in after_text.splitlines()
            if line.startswith("flask_http_request_duration_seconds_bucket{")
        )

        assert 'path="' not in after_text
        assert "unknown-cardinality-probe-" not in after_text
        assert "nonexistent-project-" not in after_text

        assert after_series[unknown_key] == before_series[unknown_key] + 25.0
        assert after_series[proj_404_key] == before_series[proj_404_key] + 10.0
        assert after_series[proj_200_key] == before_series[proj_200_key] + 1.0

        # No new histogram count or bucket time series should be spawned by new paths/IDs
        assert set(after_series.keys()) == set(before_series.keys())
        assert after_bucket_lines == before_bucket_lines


def test_metrics_isolated_app_bounded_output_on_unknown_and_dynamic_urls():
    """Verify standalone isolated app with group_by='endpoint' produces strictly bounded /metrics."""
    isolated_registry = CollectorRegistry()
    isolated_app = Flask(__name__)

    @isolated_app.route("/health")
    def health_check():
        return "ok"

    @isolated_app.route("/api/platform/projects/<project_id>")
    def project_detail(project_id):
        return project_id

    PrometheusMetrics(isolated_app, registry=isolated_registry, group_by="endpoint")
    client = isolated_app.test_client()

    # Prime initial series (health 200, dynamic route 200, unknown 404)
    assert client.get("/health").status_code == 200
    assert client.get("/api/platform/projects/init-id").status_code == 200
    assert client.get("/unknown-init-404").status_code == 404

    baseline_text = client.get("/metrics").get_data(as_text=True)
    baseline_series = _extract_duration_count_series(baseline_text)

    # Hammer with 50 unique unknown 404 URLs and 20 unique parameterized IDs
    for idx in range(50):
        assert client.get(f"/bot-scanner-probe-{idx}.php").status_code == 404
    for idx in range(20):
        assert client.get(f"/api/platform/projects/proj-{idx}").status_code == 200

    final_text = client.get("/metrics").get_data(as_text=True)
    final_series = _extract_duration_count_series(final_text)

    assert 'path="' not in final_text
    assert "bot-scanner-probe-" not in final_text
    assert set(final_series.keys()) == {
        'endpoint="health_check",method="GET",status="200"',
        'endpoint="project_detail",method="GET",status="200"',
        'endpoint="None",method="GET",status="404"',
    }
    assert final_series['endpoint="None",method="GET",status="404"'] == 51.0
    assert final_series['endpoint="project_detail",method="GET",status="200"'] == 21.0
    assert set(final_series.keys()) == set(baseline_series.keys())
    # Only counter digit characters (e.g. 1.0 -> 51.0) may increase; no unbounded text expansion
    assert abs(len(final_text.encode("utf-8")) - len(baseline_text.encode("utf-8"))) <= 64


def test_api_status():
    client = app.test_client()
    response = client.get("/api/status")
    assert response.status_code == 200
    data = response.json
    assert data["status"] == "online"
    assert data["service"] == "devsecops-platform"
    assert data["client_name"] == "ABC Free Consultants"
    assert "database" in data
    assert "pipeline" in data
    assert data["pipeline"]["ci_runner"] == "GitHub-hosted Runner (ubuntu-latest)"
    assert data["pipeline"]["sast_scanner"] == "SonarQube (SonarScanner CLI)"
    assert data["pipeline"]["vulnerability_scanner"] == "Aqua Security Trivy (OS, Package & Docker Scan)"


def test_api_contact_valid():
    client = app.test_client()
    payload = {
        "name": "Alex Mercer",
        "email": "alex.mercer@enterprise.com",
        "company": "Mercer Global Dynamics",
        "service": "cloud",
        "message": "We need architectural guidance for automating our multi-region Kubernetes deployments."
    }
    response = client.post("/api/contact", json=payload)
    assert response.status_code == 201
    data = response.json
    assert data["status"] == "success"
    assert "reference_id" in data
    assert data["reference_id"].startswith("ABC-")
    assert "storage" in data


def test_api_contact_invalid_email():
    client = app.test_client()
    payload = {
        "name": "Alex Mercer",
        "email": "not-an-email",
        "company": "Mercer Global",
        "service": "security",
        "message": "Testing invalid email rejection handling."
    }
    response = client.post("/api/contact", json=payload)
    assert response.status_code == 400
    assert "error" in response.json
    assert response.json["field"] == "email"


def test_api_contact_missing_fields():
    client = app.test_client()
    payload = {
        "name": "Alex Mercer",
        "email": "alex@mercer.com"
        # missing company, service, message
    }
    response = client.post("/api/contact", json=payload)
    assert response.status_code == 400
    assert "error" in response.json


def test_api_contact_get():
    client = app.test_client()
    response = client.get("/api/contact")
    assert response.status_code == 200
    data = response.json
    assert data["status"] == "success"
    assert "total_count" in data
    assert isinstance(data["requests"], list)
