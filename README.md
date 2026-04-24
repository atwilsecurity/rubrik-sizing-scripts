# Rubrik Sizing Scripts

This repository contains sizing scripts for use by Rubrik Sales Engineers and Rubrik customers to gather data for Rubrik sizing.

CODE HERE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

---

## Security Hardening (this fork)

This fork is a security-hardened copy of the upstream Rubrik sizing scripts. The
upstream repository is preserved as the `upstream` git remote. A pre-execution
security review identified one Critical and twenty-two High severity findings
across these scripts; the patches below address all twenty-three findings that
are tractable in script-level code, and document the five remaining findings
(static read-only Oracle metadata SQL) that are accepted risk.

Maintainer: Wil Ramos &lt;gcp@onevm.io&gt;
Review date: 2026-04-24

### `ORACLE/dataCollector.sh` &mdash; 1 Critical + 6 High

- Removed the `eval` codepath that re-parsed user-supplied input as shell
  (CWE-78 / OWASP A03:2021). The script now invokes `sqlplus` via argv with no
  shell re-parse.
- Added `set -euo pipefail` and a hardened `IFS` so that word-splitting on
  pathological input cannot smuggle additional arguments.
- Replaced ad-hoc parameter handling with strict regex allowlists for host,
  port, SID, Oracle version, and db_unique_name.
- The SYSTEM password is now read once per database from the controlling tty
  with `read -rs` (no echo, no shell history), instead of being passed as a
  positional argument or stored in the script.
- Temporary files use `mktemp` with a secure umask; trap removes them on exit.

### `CLOUD/Get-AzureSizingInfo.ps1` &mdash; 1 High

- Added regex validators for `-SubscriptionIds` and `-ManagementGroupNames`
  before they reach Az API calls, blocking injection of additional
  comma-separated identifiers.

### `CLOUD/Get-AWSSizingInfo.ps1` &mdash; 4 High

- Added allowlists for AWS regions, 12-digit account IDs, and cross-account
  IAM role names (`-CrossAccountRoleName`).
- Added per-iteration validation of `account.Id` returned by AWS Organizations
  before it is interpolated into role-ARNs or sts:AssumeRole calls.

### `CLOUD/Get-GCPSizingInfo.ps1` &mdash; 2 High

- Introduced `Test-GcpProjectId` (RFC-compliant project-ID allowlist) and
  applied it to both the `-projectFile` and `-projects` codepaths so that an
  arbitrary attacker-controlled string cannot reach `gcloud` invocations.

### `MSSQL/CollectSQLProfile.ps1` &mdash; 4 High

- `-QueryPath` is now `Resolve-Path`-normalized and UNC paths are refused.
- `-SQLInstance` is validated against an allowlist (host, host\instance,
  host,port, host:port).
- Defence in depth: every `.sql` file is re-resolved immediately before
  execution rather than being trusted from the directory listing.

### `VMWARE/Get-VMwareDiskStats.ps1` &mdash; 5 High

- Regex allowlists added for `-server`, `-user`, and per-VM `vm.Name` before
  any value reaches `Connect-VIServer` or `Get-Stat`.
- `-password` is now a `[SecureString]`; callers either pass
  `(Read-Host -AsSecureString)` or omit the parameter and accept the
  `Get-Credential` prompt. The plaintext-string codepath is gone.
- `Assert-SafePath` validates `-importVMfile` and `-outputVMfile` (existence /
  parent-must-exist semantics, no UNC, no traversal).
- Fixed a pre-existing typo (`$outVMFile` &rarr; `$safeOutVMfile`) on the
  output-write line that would otherwise silently drop results.

### `IDENTITY/Get-EntraHumanIdentity.ps1` &mdash; 1 High

- Added `ConvertTo-SafeLogToken`, which strips control characters, truncates
  oversize values, and SQL-quotes the result before any parameter is written
  to the audit log.
- Sensitive-named parameters (`token`, `cred`, `password`, `secret`, `key`,
  `apikey`, case-insensitive) are redacted to `<redacted>` in the log line.

### `ORACLE/rbkDataCollection*.sql` &mdash; 5 High (accepted risk, documented)

These four files (`rbkDataCollection.sql`, `rbkDataCollection_11g.sql`,
`rbkDataCollection_121.sql`, `rbkDataCollection_12c.sql`) issue read-only
queries against Oracle's own dictionary views (`v$database`, `dba_segments`,
`dba_data_files`, etc.). The "user input" flagged by the scanner is in fact
Oracle metadata that the DBA already has SELECT on; the queries do not
construct dynamic SQL from external strings.

The patches in this fork:

- Remove a dead `--conn SYSTEM@$1` comment that suggested run-time string
  interpolation but was never executed.
- Replace one `select *` with explicit column projection so future schema
  drift cannot leak unintended columns.
- Add a header REM block documenting the threat model and the basis for
  accepting the residual risk.

### Verification

- `ORACLE/dataCollector.sh`: `shellcheck` clean and `bash -n` clean.
- All nine patched PowerShell files: parse-tested under PowerShell 7.4.6.
- `.sql` files: comments-only / single-keyword changes, manually reviewed.
