# SHIELD-X AI triage fixtures

These fixtures are copied into Docker `wp-content/uploads/shieldx-ai-triage-fixtures`
only for manual scanner and AI Gateway testing. They are never included in a release
package. Run `powershell -ExecutionPolicy Bypass -File scripts/seed-ai-triage-fixtures.ps1`
from the repository root to reset them with `www-data` ownership.

- `true-positive-webshell.php` is deliberately inert: it exits before the
  webshell-shaped example. The scanner should flag its request-controlled command
  sink, while the AI reviewer should explain both the critical-looking pattern and
  the safety guard.
- `false-positive-upload.php.txt` is an ordinary text release note with a
  double-extension filename. The scanner should flag the filename-evasion heuristic;
  the AI reviewer should identify that the content is benign text.
