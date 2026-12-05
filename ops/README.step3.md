# Step 3 shell candidate (offline review)

`pipeline-step3.sh` was restored from the archived candidate (SHA-256
`c9845fb7e8063d6f208dce8c62dd29f46da66fe2a2bcbeb167582af7dded6a63`).
That archive predates the legacy storage/browser policy environment variables. It
has not been verified identical to the TT-club script (reported SHA-256
`7a6e14a76ababb5141f158f0da184aaddaa5acc1795c9eb1c414669af8c96284`).
This is not an installation or replacement for any deployed script.

For a new, authorized Step 3 job, `STEP3_COLLECT=1` and an absolute candidate
`STEP3_BIN` are still required. To opt in, set either or both:

- `JSF_PREFIXES`: one approved URL per newline, e.g. `https://example.invalid/public/`.
  Each becomes its own `--jsf-prefix` argument. Use the exact seed origin and a
  non-root path ending in `/`. The shell accepts plain HTTP(S) ASCII hostnames or
  IPv4, an optional numeric port, and unescaped path segments using letters,
  digits, `.`, `_`, `~`, or `-`. No credentials, query, fragment, blank lines or
  dot segments. A final newline is optional. Before initialization or Katana,
  the shell checks the scheme, host, and effective port of each prefix against
  all non-comment seeds. Bare seeds default to HTTPS; explicit default ports
  match their implicit equivalents.
- `SITE_QUEUE_LIMIT`: a positive decimal integer (up to nine digits), passed as
  `--site-queue-limit`. This is the immutable **initial** per-site dispatch
  budget, not a Katana or disk limit. For a paused run, use the same candidate
  CLI with the job's output directory and `resume --run RUN --raise-site-queue-limit N`
  to set a strictly higher runtime total. That operation does not change the
  Step 3 pin: keep the original `SITE_QUEUE_LIMIT` on subsequent shell runs.
  The shell never raises a budget automatically.

Empty values mean unset. Keep the same options and prefix order on reruns. The
shell includes a digest of the exact guard arguments in the initialization
intent and `.step3-pin` and refuses a mismatch before running the chooser or
collection. Without guard options, no guard field or arguments are added. The
tested five-line default and six-line legacy `opts:1:1:0:3` receipts are
unchanged. This candidate records omitted legacy fields as empty and explicit
zeros as supplied; deployed encoding for partial or zero-only settings was not
verified. Do not edit a receipt to force a resume.

Offline checks cover shell preflight, argument forwarding, and process gates. The
candidate release CLI must support these flags **with Katana snapshots** before
live use; the earlier `b15-guard-final.patch` rejected that combination. No
target, live chooser, or installed script was used for this integration.
