# Security

Use Decoyloom only on systems and networks you administer or have explicit
permission to monitor. Start on a dedicated, isolated host with loopback
bindings. Protect the management API, evidence, backups and collector tokens.
Only synthetic data belongs in the decoy.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting option on the Security tab when
available. Otherwise contact the repository owner privately to arrange a
secure channel. Do not post exploit details, keys, captured requests or
visitor identifiers in public issues. Include the affected commit, deployment
profile, impact and a minimal reproduction with synthetic data.

## Release review

Before changing repository visibility, review all branches, tags, Git history,
author metadata, Actions logs and artifacts, pull requests, issues, releases
and package registries. Scan for secrets and personal data. Revoke exposed
credentials before cleaning history. Verify synthetic fixtures and redistribution
rights, choose a license, enable private vulnerability reporting and secret
protection where available, and review image dependencies and provenance.
Test a clean installation and recovery from backup. Repository visibility
and authorization to operate a public sensor are independent decisions.

## Credential checks

CI runs a checksum-verified Gitleaks binary against the checkout and fetched
Git history on pushes and pull requests. This repository starts from a single
reviewed tree. Keep any future scanner exceptions narrowly scoped.

CI runs after upload. Inspect staged changes before pushing and keep local
credentials, evidence and backups outside the checkout. Pattern matching
cannot detect every credential. If a secret reaches Git or a workflow log,
revoke or rotate it immediately, then review access and remove exposed copies.
