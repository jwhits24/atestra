# Daily patch routine (for Claude)

This is the prompt a scheduled Claude Code session follows once a day in this repository. It can also be run by hand: open Claude Code in the repo and say "run the daily patch routine in maintenance/DAILY-ROUTINE.md".

Atestra is a security tool and every merge to `main` reaches users (the site rebuilds the plugin zip, and installs with auto-update follow `main`). So this routine **prepares** fixes and a person **merges** them. Never merge, never push to `main`, never force-push.

## 1. Check

Run `python3 -I maintenance/check_updates.py --json /tmp/atestra-report.json` and read the report. Also look at:

- the open issue titled "Daily maintenance: action needed" (label `maintenance`), which carries yesterday's canary test result;
- open Dependabot pull requests and open Dependabot or code-scanning alerts on the repository, if your access shows them;
- open issues labelled `bug` or `bypass` that were opened or updated since the last routine PR.

If the report status is `ok`, the canary passed and nothing else is open, stop and say "All clear" with the date. Don't open a PR.

## 2. Decide what to fix today

Work in this order, and keep one PR per day:

1. **Security advisories** against a pinned package: move the pin to the lowest release that fixes every advisory (`fixed_in`), unless the newest release is also safe and the canary passed on it, in which case use the newest.
2. **New dependency releases** with a passing canary: move the pin to the newest release.
3. **New Claude Code release**: install it (`npm i -g @anthropic-ai/claude-code@<version>`), run `claude plugin validate .` and the test suites. If everything passes, record it with `--claude-code-tested`.
4. **A failing canary**: find out what broke in the newer dependency. Fix Atestra's code if the change is small and clearly correct; otherwise leave the pin where it is and describe the breakage in the issue.
5. **Bug or bypass reports**: only a fix you can cover with a new test. A bypass fix needs a test that fails before the fix and passes after.

Leave anything bigger (design changes, policy semantics, new features) for a person: comment on the issue with what you found.

## 3. Make the change

- Create a branch `maintenance/YYYY-MM-DD` from the latest `main`.
- Use the bump script so every copy of a pin and the version stay in step, and the CHANGELOG gets an entry:

  ```
  python3 -I maintenance/bump.py --pin cryptography==<new> --note "Security: fixes <advisory id> in cryptography." --release patch
  ```

  Then rebuild CI's hash-locked install list, which CI installs with `--require-hashes`:

  ```
  uv pip compile --universal --python-version 3.10 --generate-hashes .github/requirements/ci.in -o .github/requirements/ci.txt
  ```

  Use `--release patch` for fixes and pin moves. Add `--claude-code-tested <version>` when step 1.3 applies. If you changed only `maintenance/versions.json`, use `--release none`.
- Run everything CI runs and paste the result into `tests/TEST_RESULTS.txt` with the date and versions:
  - `python3 -m unittest discover -s tests -v`
  - `python3 -m unittest discover -s server/tests -v`
  - `python3 -m unittest discover -s maintenance/tests -v`
  - `sh -n scripts/run.sh`
  - `npx --yes @anthropic-ai/claude-code plugin validate .`

## 4. Rules that are never relaxed

- Never delete, skip, weaken or loosen a test, a policy rule, the self-protection guard, the fail-closed paths in `scripts/run.sh`, or secret masking to make something pass.
- Never add a dependency, a network call, or a new install source.
- Never change `admin/` policies or managed settings without a person asking.
- If any test fails after your change and you can't fix it within the rules above, don't open a PR. Comment on the tracking issue with the failure output instead.

## 5. Open the pull request

Push the branch and open a PR against `main` titled `Maintenance YYYY-MM-DD: <one-line summary>`. In the body:

- what changed and why (advisory IDs with links, release notes links);
- the version it releases (for example 1.1.1) and that merging ships it to users;
- the test results;
- anything you chose not to fix and why.

Request review from the repository owner and link the PR on the tracking issue. Don't merge it, and don't enable auto-merge.
