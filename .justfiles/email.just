# The helper builds this checkout's Genesis and scenario runner, owns the journal, and accepts only
# exact executed counts, so a missing case, a skip or a filter is a failure, never a pass.
[doc("Check real signup, resend, reset, or all three with an owned Mailpit capture")]
test-email-mailpit case:
  #!/usr/bin/env bash
  set -euo pipefail
  selected={{quote(case)}}
  case "$selected" in
    all) exec python3 "{{root}}/scripts/email-qualification.py" run mailpit ;;
    signup|resend|reset) exec python3 "{{root}}/scripts/email-qualification.py" run mailpit --only "mailpit_$selected" ;;
    *) echo "Unknown Mailpit auth case." >&2; exit 2 ;;
  esac

[doc("Run every counted outage, restart, replica and recovery case")]
test-email-reliability:
  python3 "{{root}}/scripts/email-qualification.py" run reliability

[doc("Run the counted fresh-schema restart and invalid-input cases")]
test-email-fresh-deploy:
  python3 "{{root}}/scripts/email-qualification.py" run fresh-deploy

[doc("Compare idle and relay-outage load on the same candidate and fixtures")]
test-email-load mode:
  #!/usr/bin/env bash
  set -euo pipefail
  [[ {{quote(mode)}} == compare ]] || { echo "Unknown load mode." >&2; exit 2; }
  load="{{root}}/scripts/test-email-load"
  [[ -f "$load" ]] || { echo "Missing required load fixture scripts/test-email-load." >&2; exit 1; }
  exec bash "$load" compare

# Fail-closed package gate over the local OCI candidates; it needs an operator-attested isolated Podman and
# refuses to run without it. The script header lists the counted cases and what it does not cover.
[doc("Qualify the built Permesi and Genesis images from the SETUP bootstrap on an operator-verified Podman")]
test-email-fresh-package *args:
  bash "{{root}}/scripts/test-email-fresh-package" {{args}}

[doc("Verify captured signup email in an owned development browser stack")]
test-email-dev-stack case="dev":
  bash "{{root}}/scripts/test-email-dev-stack" {{quote(case)}}
