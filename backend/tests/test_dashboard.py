import re
import subprocess
import tempfile
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = ROOT / "dashboard.html"


class DashboardParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.scripts = []
        self._in_script = False
        self._script_parts = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "script":
            self._in_script = True
            self._script_parts = []

    def handle_data(self, data):
        if self._in_script:
            self._script_parts.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._in_script:
            self.scripts.append("".join(self._script_parts))
            self._in_script = False


def test_dashboard_has_no_duplicate_ids():
    parser = DashboardParser()
    parser.feed(DASHBOARD.read_text(encoding="utf-8"))
    duplicates = [key for key, count in Counter(parser.ids).items() if count > 1]
    assert not duplicates, f"Duplicate dashboard IDs: {duplicates}"


def test_dashboard_inline_javascript_parses():
    parser = DashboardParser()
    parser.feed(DASHBOARD.read_text(encoding="utf-8"))
    assert parser.scripts, "No inline dashboard scripts found"
    for index, source in enumerate(parser.scripts):
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8") as handle:
            handle.write(source)
            handle.flush()
            result = subprocess.run(
                ["node", "--check", handle.name],
                capture_output=True, text=True
            )
        assert result.returncode == 0, (
            f"Dashboard script {index} syntax error:\n{result.stderr}"
        )


def test_dashboard_core_controls_exist():
    parser = DashboardParser()
    parser.feed(DASHBOARD.read_text(encoding="utf-8"))
    ids = set(parser.ids)
    required = {
        "logRows", "logSearch", "simulateBtn", "testAiBtn", "exportBtn",
        "clearBtn", "topModeBadge", "aiEngineBadge", "alertList",
        "classDistribution", "sourceDistribution", "requestPreventionBtn",
        "preventionActions"
    }
    assert required.issubset(ids), f"Missing dashboard controls: {sorted(required - ids)}"

def test_dashboard_refresh_uses_live_health_model_state():
    source = DASHBOARD.read_text(encoding="utf-8")
    assert 'fetch(API_BASE_URL + "/health"' in source
    assert "healthData.api_online !== true" in source
    assert "typeof healthData.model_loaded !== \"boolean\"" in source
    assert "modelLoaded = healthData.model_loaded;" in source
