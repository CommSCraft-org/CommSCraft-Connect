# Security policy

## Supported versions

Only the newest release gets security fixes. Since 1.0.0 every release takes the next version
number and replaces the previous one; please update before reporting.

| Version | Supported |
|---|---|
| newest release ([releases](https://github.com/CommSCraft-org/CommSCraft-Connect/releases/latest)) | yes |
| every older release | no |

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/CommSCraft-org/CommSCraft-Connect/security/advisories/new)
(also under *Security › Advisories* of the repository). Do not open a public issue, pull request
or discussion for a vulnerability.

Please include the version, the affected component, steps to reproduce and the impact you
expect. Use synthetic accounts and data only: no real credentials, server names, captures or
logs of a real deployment.

## What happens next

1. **Acknowledgement:** within 7 days.
2. **Assessment:** within 14 days we tell you whether we accept the report and how severe we
   rate it.
3. **Fix:** a fixed release as soon as possible; for a critical or high severity issue we aim
   for 30 days, otherwise for the next regular release.
4. **Disclosure:** coordinated with you. The advisory is published together with or after the
   fixed release, normally within 90 days of the report. You are credited unless you ask not
   to be.

If you get no acknowledgement within 7 days, please add a comment to your private report.

## Scope

In scope: the code in this repository and the release packages published here (Flatpak, deb,
rpm, Arch). Out of scope: Skype for Business Server, Exchange and other Microsoft products
(report those to Microsoft), and vulnerabilities in distribution packages of system libraries
(report those to the distribution; we update the libraries we bundle).

How CommSCraft is built to be secure is described in [`docs/security.md`](docs/security.md).
