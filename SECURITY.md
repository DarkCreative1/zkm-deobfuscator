# Security policy

## Supported versions

Security fixes are applied to the latest release and the `main` branch.
Older releases do not receive backports.

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** rather than in a public
issue:

- Open a [private vulnerability report](https://github.com/DarkCreative1/zkm-deobfuscator/security/advisories/new)
  (GitHub Security Advisories), or
- contact the maintainer directly via the email listed on the GitHub profile.

Include the affected version, a minimal reproduction, and the impact you
observed. You will receive an acknowledgement within a reasonable time; please
give the maintainer a chance to fix the issue before public disclosure.

## Security model of the tool

zkm-deobfuscator analyzes **untrusted input** (obfuscated jars), so its
defaults are deliberately conservative:

| aspect | default | notes |
| --- | --- | --- |
| code execution from the input jar | **off** | `--dyn` opts in; runs input code on the host JVM **without sandboxing** |
| `--run` child JVM | bounded | `-Xmx512m`, wall-clock timeout (default 120 s, `--run-timeout`), 1 MiB output capture cap |
| archive parsing | capped | 64 MiB per entry, 512 MiB total, 200 000 entries; duplicate and hostile entry names rejected |
| output writing | atomic | temp file + re-read + atomic move; only after verification passes |
| input protection | enforced | the CLI refuses `input == output` |

Things this project explicitly does **not** claim:

- Process isolation, heap limits and timeouts are **not** a security sandbox.
  `--dyn` and `--run` execute jar bytecode with the full privileges of your
  user account. Treat them as "run this program", not "inspect this program
  safely".
- The tool does not detect whether an input jar is actually ZKM-protected.
  Generic cleanup passes also apply to non-ZKM jars; keep a backup of your
  input.

## Authorized use

This tool exists to maintain and audit software you own or are authorized to
analyze (for example recovering from a lost source tree, or verifying your own
protected builds). Do not use it to circumvent protections on software you do
not have the rights to analyze. Zelix KlassMaster is a commercial product of
Zelix Pty Ltd; this project is not affiliated with or endorsed by Zelix.

## Dependency security

- Runtime dependencies are vendored under `lib/` with SHA-256 checksums
  recorded in `lib/SHA256SUMS` and verified in CI on every run.
- Dependabot tracks GitHub Actions and Gradle dependencies weekly.
- CodeQL analyzes the Java code on every push, PR, and weekly.
