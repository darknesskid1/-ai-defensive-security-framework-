# Community release gate

Complete these checks before a public release. A passing check applies only to the exact revision reviewed.

- [ ] Review the complete source snapshot, dependencies and license provenance.
- [ ] Review all history, branches, commit author metadata, releases, PRs, CI artifacts and logs, or publish a clean snapshot in a new repository.
- [ ] Exclude real incident data, credentials, private URLs, personal information, malware and client records.
- [ ] Use a privacy-preserving commit identity where appropriate.
- [ ] Confirm the GitHub Sponsors profile and repository funding button.
- [ ] Confirm CI succeeds on the release commit; record exact test output.
- [ ] Review synthetic examples and English/Portuguese documentation.
- [ ] Confirm private vulnerability reporting is enabled if available.
- [ ] Tag the verified snapshot and publish release notes with explicit limitations.
- [ ] Check the public repository anonymously before outreach.

A clean snapshot is preferred over changing the visibility of a private repository with unrelated historical branches. Do not change repository visibility before the maintainer approves the reviewed release.
