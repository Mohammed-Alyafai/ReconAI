"""The redesigned /dashboard page: served to signed-in users, one stylesheet, ES-module entry."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_dashboard_page_renders_single_stylesheet_and_module():
    import web.app as web
    with web.app.test_client() as client:
        response = client.get("/dashboard")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert html.count('rel="stylesheet"') == 1
    assert "css/dashboard.css" in html and "js/dashboard/app.js" in html
    assert 'name="csrf-token"' in html
    assert response.headers["Cache-Control"].startswith("no-store")


def test_dashboard_is_a_read_endpoint_for_signed_in_roles():
    from web import access
    assert "dashboard" in access.READ_ENDPOINTS
    assert "dashboard" not in access.PUBLIC_ENDPOINTS


def test_dashboard_modules_only_call_existing_api_routes():
    import re
    import web.app as web
    rules = [r.rule for r in web.app.url_map.iter_rules()]
    patterns = [re.compile("^" + re.sub(r"<[^>]+>", "[^/]+", rule) + "$") for rule in rules]
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "web/static/js/dashboard").glob("*.js"))
    for url in set(re.findall(r"`(/api/[^`?]+)", source)) | set(re.findall(r'"(/api/[^"?]+)', source)):
        concrete = re.sub(r"\$\{[^}]+\}", "1", url)
        assert any(p.match(concrete) for p in patterns), url
