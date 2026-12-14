"""Run the two bundled demo reports in headless Chrome with no test libraries."""

import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "windows": """
      check($('records').children.length === 3);
      check($('detail').textContent.includes('8214'));
      check($('detail').textContent.includes('15 min after grant'));
      document.querySelector('.pivot').click();
      check($('records').children.length === 4);
      check($('records').textContent.includes('8271'));
      $('clear').click();
      check($('records').children.length === 5);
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
      $('log-tab').click();
      $('next').click();
      check($('records').textContent.includes('EV-009'));
      $('prev').click();
      check($('records').textContent.includes('EV-001'));
    """,
}


def run():
    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    if not chrome:
        raise SystemExit("Install Chrome or Chromium for this optional check.")
    with tempfile.TemporaryDirectory() as temp:
        for name, checks in CHECKS.items():
            page = (ROOT / "demo" / f"{name}.html").read_text(encoding="utf-8")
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
    run()
