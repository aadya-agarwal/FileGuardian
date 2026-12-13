"""The README and the version label must match the code: both had drifted from it."""
import os
import re

import config
from app import app as flask_app

with open(os.path.join(config.BASE_DIR, "README.md"), encoding="utf-8") as fh:
    README = fh.read()


def test_every_api_endpoint_in_the_readme_exists():
    def shape(path):
        return re.sub(r"<[^>]+>", "<>", path)

    real = {(method, shape(rule.rule)) for rule in flask_app.url_map.iter_rules() for method in rule.methods}
    documented = re.findall(r"^\| `(GET|POST|PUT|DELETE)` \| `([^`]+)`", README, re.M)
    assert len(documented) > 20
    assert [d for d in documented if (d[0], shape(d[1])) not in real] == []


def test_every_file_in_the_readme_tree_exists():
    tree = README.split("## 📁 Repository Structure")[1].split("```")[1]
    tracked = {name for _, _, files in os.walk(config.BASE_DIR) for name in files}
    named = {n for line in tree.splitlines() for n in re.findall(r"[\w./-]+\.(?:py|html|js|css|sh|md|toml|yaml|txt|pptx)\b",
                                                                 line.split("#")[0])}
    assert len(named) > 30
    assert sorted(n for n in named if os.path.basename(n) not in tracked) == []


def test_script_style_suites_never_touch_the_real_database():
    """They run without pytest, so nothing loads conftest.py for them; one filled ./data with test events."""
    for name in ("test_v2_regression.py", "test_live_e2e.py", "stress_test_db.py"):
        with open(os.path.join(config.BASE_DIR, "tests", name), encoding="utf-8") as fh:
            code = fh.read()
        assert 0 < code.find("\nimport conftest") < min(code.find("\nimport config\n") % 10**9, code.find("\nfrom database") % 10**9), name


def test_dashboard_shows_the_one_version_number():
    html = flask_app.test_client().get("/").get_data(as_text=True)
    assert f">{config.VERSION}</span>" in html and "2.0" not in html.split("<main")[0]


def test_menu_switches_to_a_drawer_at_one_width():
    """style.css and main.js must agree, or the menu button does nothing between the two widths."""
    def read(*parts):
        with open(os.path.join(config.BASE_DIR, "static", *parts), encoding="utf-8") as fh:
            return fh.read()
    width = re.search(r"MENU_DRAWER = window.matchMedia\('\(max-width: (\d+)px\)'\)", read("js", "main.js")).group(1)
    assert re.search(rf"@media \(max-width: {width}px\) \{{\s*\.sidebar, \.sidebar\.collapsed \{{", read("css", "style.css"))
