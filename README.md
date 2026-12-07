# owasp-top10-secure-coding

Vulnerable and fixed Python code for every category of the OWASP Top 10 (2025), side by side, with tests that prove each attack works against the vulnerable version and fails against the fixed one.

![CI](https://github.com/eriksalihu/owasp-top10-secure-coding/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

> **Warning:** every function whose name starts with `vulnerable_` is insecure on purpose. It exists to be read and tested. Never copy it into real code.

## Overview

Each module in `owasp_top10/` covers one category. It puts a `vulnerable_*` function next to its `fixed_*` counterpart, so the difference is a few lines apart, and explains the flaw and the fix in the docstrings. The tests in `tests/` run the attack against both: the test for the vulnerable version passes when the attack succeeds, and the test for the fixed version passes when it is blocked. Everything uses the Python standard library and runs offline.

## Features

- ✅ All 10 categories of the OWASP Top 10 (2025), 75 tests in total
- ✅ A command-line demo that runs each attack against both versions: `python -m owasp_top10 demo a05`
- ✅ CI on Python 3.11 to 3.15: Ruff, pytest, Bandit, a gitleaks scan of the git history, and every demo
- ✅ A scanner coverage job that shows which vulnerable examples Bandit and Ruff can detect on their own
- ✅ Standard library only: nothing to install to run the examples
- ☐ A small Flask app that serves the examples over HTTP, for testing with Burp Suite or OWASP ZAP
- ☐ More than one example for the broadest categories (A01, A05)

## Architecture

```mermaid
flowchart LR
    subgraph module["owasp_top10/aXX_*.py"]
        vuln["vulnerable_*()"]
        fixed["fixed_*()"]
        demo["demo()"]
    end
    tests["tests/test_aXX_*.py"] -- "attack succeeds" --> vuln
    tests -- "attack is blocked" --> fixed
    cli["python -m owasp_top10 demo"] --> demo
    demo --> vuln
    demo --> fixed
    ci["GitHub Actions"] --> tests
    ci --> scan["Bandit, Ruff, gitleaks"]
```

## Quick start

Requires Python 3.11 or newer.

```bash
git clone https://github.com/eriksalihu/owasp-top10-secure-coding.git
cd owasp-top10-secure-coding
python -m owasp_top10 list
python -m owasp_top10 demo all
```

To run the tests and linters:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v
ruff check . && bandit -c pyproject.toml -r owasp_top10
```

## Usage

```text
$ python -m owasp_top10 demo a05
== A05:2025 Injection
vulnerable: find_user("' OR '1'='1") -> [(1, 'alice', 'user'), (2, 'admin', 'admin')]
fixed:      find_user("' OR '1'='1") -> []
vulnerable: ping('example.com; echo INJECTED') -> ['pinging example.com', 'INJECTED']
fixed:      ping('example.com; echo INJECTED') -> ValueError: invalid host name: 'example.com; echo INJECTED'

$ python -m owasp_top10 demo a07
== A07:2025 Authentication Failures
vulnerable: attacker has id 1001, guesses 1002 -> user 'alice'
vulnerable: planted id 'planted-by-attacker' -> user 'alice'
fixed:      planted id 'planted-by-attacker' -> user None
```

## The examples

| Category | Vulnerable | Fixed | CWE |
|---|---|---|---|
| A01 Broken Access Control | Returns any invoice by id; joins a user's file name to the upload folder | Checks the owner, with the same error for "missing" and "not yours"; resolves the path and checks it stays inside the folder | CWE-639, CWE-22 |
| A02 Security Misconfiguration | Defaults to debug on, secret key `dev` and CORS `*` | Debug off by default, refuses to start without a long secret key or with CORS `*` | CWE-1188 |
| A03 Software Supply Chain Failures | Installs a downloaded plugin without checking it | Checks the SHA-256 against a pinned value and validates the name; flags unpinned requirements | CWE-494, CWE-1357 |
| A04 Cryptographic Failures | Unsalted MD5 password hashes; reset tokens from `random` | scrypt with a random salt and constant-time comparison; tokens from `secrets` | CWE-916, CWE-338 |
| A05 Injection | SQL built with an f-string; a shell command built from input | Bound SQL parameters; host name validation and an argument list with no shell | CWE-89, CWE-78 |
| A06 Insecure Design | Unlimited login attempts | Account lockout after repeated failures, without checking the password while locked | CWE-307 |
| A07 Authentication Failures | Counter-based session ids, session fixation, no expiry | Random 256-bit ids, a new id on every login, expiry and logout | CWE-330, CWE-384, CWE-613 |
| A08 Software or Data Integrity Failures | Unpickles a cookie, which runs code chosen by the attacker | JSON signed with HMAC-SHA256, checked before parsing | CWE-502, CWE-345 |
| A09 Security Logging and Alerting Failures | Logs the password; newlines in the username forge log lines; failures look like successes | No password parameter, control characters escaped, failures as warnings, an alert after repeated failures | CWE-532, CWE-117, CWE-778 |
| A10 Mishandling of Exceptional Conditions | Grants access when the role service fails; returns the stack trace | Denies access on failure and logs it; generic error with an id for the logs | CWE-636, CWE-209 |

## How it works

Take A05. `vulnerable_find_user` builds `... WHERE username = '{username}'`, so the input `' OR '1'='1` closes the string and adds a condition that is always true, and the query returns every user. `fixed_find_user` sends the query with a `?` placeholder and passes the username separately, so the database never reads it as SQL. The tests assert both outcomes, and also that a `DROP TABLE` payload leaves the table intact.

The other modules follow the same pattern. The tests use fakes instead of real infrastructure: an in-memory SQLite database, a temporary folder, a fake clock for lockouts and session expiry, and `echo` instead of `ping`. The A08 attack payload calls a harmless function that only records that it ran.

### Scanner coverage

The vulnerable lines carry `# nosec` and `# noqa` comments so that the normal CI run stays green. A separate CI job runs the scanners with those suppressions ignored. On a local run with Bandit 1.9.4 and Ruff 0.17.6:

| Example | Bandit | Ruff (`S` rules) |
|---|---|---|
| A04 MD5 password hash | B324 (high) | S324 |
| A04 `random` reset token | B311 (low) | not flagged |
| A05 SQL built with an f-string | B608 (medium) | S608 |
| A05 `shell=True` | B602 (high) | S602 |
| A08 `pickle.loads` | B301 (medium) | S301 |
| A01, A02, A03, A06, A07, A09, A10 | not flagged | not flagged |

Static analysis catches dangerous function calls. It cannot know that an invoice belongs to someone else, that a login has no rate limit or that an error handler fails open. Seven of the ten categories here need tests and code review instead.

## Authorized use only

The vulnerable functions run only against the in-memory data and temporary files the examples create themselves. Do not adapt them to test systems you do not own or have no written permission to test.

## Limitations

- Each category has one or two short examples. Real-world variants are much broader.
- The examples are plain functions, not a running web application, so they cannot be tested with a proxy such as Burp Suite yet.
- The scanner coverage table reflects these specific examples and tool versions, not the tools in general.

## License

MIT
