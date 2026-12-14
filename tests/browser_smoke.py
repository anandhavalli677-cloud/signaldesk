"""Check a selected dashboard, or all four, in headless Chrome."""

import argparse
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from signaldesk.live import SAMPLE, snapshot
from signaldesk.report import render_html

ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "replay": """
      $('restart').click();
      check($('position').textContent === '1 of 6');
      $('next').click();
      check($('alerts').textContent === '0');
      $('next').click();
      check($('alerts').textContent === '2');
      check($('status').textContent === 'Admin granted');
      $('next').click();
      check($('duration').textContent === '15 min');
      $('next').click();
      $('next').click();
      check($('alerts').textContent === '3');
      check($('finding').textContent.includes('OPS-03'));
      check($('next').disabled);
      $('restart').click();
      check($('timeline').children.length === 1);
      check($('alerts').textContent === '0');
      check(!$('next').disabled);
      check($('toggle').textContent === 'Play');
    """,
    "live": """
      check($('monitor').textContent.includes('Auto-refresh'));
      check($('monitor').textContent.includes('6 new alerts'));
      $('search').dispatchEvent(new Event('input', {bubbles: true}));
      check($('monitor').textContent.includes('Refresh paused'));
      check(document.querySelector('#monitor button').textContent === 'Resume');
    """,
    "windows": """
      check($('records').children.length === 3);
      check($('detail').textContent.includes('8201'));
      check($('detail').textContent.includes('8214'));
      check($('detail').textContent.includes('neha'));
      check($('detail').textContent.includes('ravi'));
      check($('detail').textContent.includes('15 min after grant'));
      document.querySelector('.pivot').click();
      check($('records').children.length === 4);
      check($('records').textContent.includes('8271'));
      check(!$('records').textContent.includes('ops-03'));
      $('clear').click();
      check($('records').children.length === 5);
      check($('records').textContent.includes('ops-03'));
    """,
    "shift": """
      check($('records').children.length === 6);
      check($('detail').textContent.includes('EV-019'));
      $('priority').value = 'medium';
      $('priority').dispatchEvent(new Event('change'));
      check($('records').children.length === 3);
      $('search').value = 'svc-clean';
      $('search').dispatchEvent(new Event('input'));
      check($('records').children.length === 1);
      $('search').value = 'no matching host';
      $('search').dispatchEvent(new Event('input'));
      check($('range').textContent === '0 results');
      check($('records').textContent.includes('No matching records'));
      check($('next').disabled && $('prev').disabled);
      $('log-tab').click();
      check($('search').value === '');
      $('next').click();
      check($('records').textContent.includes('EV-009'));
      $('prev').click();
      check($('records').textContent.includes('EV-001'));
    """,
}


def scenarios(name):
    if name != "live":
        yield name, (ROOT / "demo" / f"{name}.html").read_text(encoding="utf-8"), CHECKS[name]
        return

    # A clean checkout has no reports directory. Read only the bundled sample.
    data = snapshot(SAMPLE)
    now = datetime.now(timezone.utc)
    data["monitor"] = {
        "checked": now.isoformat(), "state": "watching", "interval": 60,
        "new_alerts": [a["id"] for a in data["alerts"]],
    }
    yield name, render_html(data), CHECKS[name]
    data["monitor"]["checked"] = (now - timedelta(hours=1)).isoformat()
    yield "live-stale", render_html(data), """
      check($('monitor').textContent.includes('Stale snapshot'));
      check(document.querySelector('#monitor button').textContent === 'Reload');
      check(!$('monitor').textContent.includes('Auto-refresh'));
    """


def run(selected=None):
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        raise SystemExit("Install Chrome or Chromium for this optional check.")
    names = [selected] if selected else CHECKS
    with tempfile.TemporaryDirectory() as temp:
        for name, page, checks in (case for key in names for case in scenarios(key)):
            script = """
              <script>
              function check(condition) {
                if (!condition) throw new Error('Dashboard check failed');
              }
            """ + checks + """
              document.body.dataset.result = 'passed';
              </script>
            """
            test = Path(temp) / f"{name}.html"
            test.write_text(page.replace("</body>", script + "</body>"), encoding="utf-8")
            result = subprocess.run(
                [chrome, "--headless", "--disable-gpu", "--disable-background-networking",
                 f"--user-data-dir={temp}/profile", "--dump-dom", test.as_uri()],
                capture_output=True, timeout=45, check=True,
            )
            if b'<body data-result="passed">' not in result.stdout:
                raise SystemExit(f"Dashboard check failed for {name}")
            print(f"{name} dashboard passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dashboard", nargs="?", choices=CHECKS, help="default: all dashboards")
    run(parser.parse_args().dashboard)
