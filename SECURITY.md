# Security policy

unrig runs on your machine. It does not send transcripts, diffs, or source code anywhere. A finding is a local verdict, not a network call.

## Supported versions

| Version | Receives fixes |
| --- | --- |
| 0.1.x | Yes |

## Report a vulnerability

Use a [private security advisory](https://github.com/santinofuentesAI/unrig/security/advisories/new) on this repository. Do not open a public issue for a bypass that is still unfixed.

Include the unrig version (`node bin/unrig.mjs --version` or `package.json`), the command you ran, and a minimal diff or transcript that shows the miss. Strip real secrets before you send it. unrig's own receipt is supposed to contain hashes, not source.

## In scope

- A skip, weakened assertion, swallowed error, or hook bypass that `unrig diff`, `unrig guard`, or `unrig audit` documents and then misses
- `unrig receipt --verify` accepting a receipt whose verdict or hashes were edited
- A receipt, HTML report, or scan result that prints a live credential instead of redacting it
- `unrig scan` missing a live `sk-` credential of 12 or more characters in `.mcp.json`
- A focused test (`it.only`, `test.only`, `fit(`, `fdescribe(`) added in a diff that `unrig diff` does not flag

## Out of scope

- `observe` mode exiting 0. That mode records and does not block. Blocking starts at `warn` for the message and `enforce` for exit code 2.
- `unrig audit` exiting 0 while the JSON verdict is `flagged`. The block for a staged diff is `unrig diff` and `unrig guard --pre-commit`.
- A token shorter than the pattern unrig publishes (`sk-` plus 12 characters, `ghp_` plus 20). Short placeholders are not treated as live keys.
- unrig does not run your test suite and does not decide whether the product under audit is correct. It decides whether the evidence was rigged.
