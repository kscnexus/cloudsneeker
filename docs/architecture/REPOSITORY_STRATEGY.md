# Repository Strategy

Keep Cloudsneeker in the existing modular monorepo. The UI, API, workers, SDK and integrations share contracts, test fixtures and release dependencies. A coordinated change should carry its compatibility checks and rollback criteria in one review.

## Review Boundaries

1. Choose the narrowest product-owned directory using the [repository map](REPOSITORY_STRUCTURE.md). Record necessary inherited-file hooks in the [hook register](../../knowledge-base/upstream-hooks.md).
2. Identify shared contracts and expected behavior in the [dependency guide](COMPONENT_DEPENDENCIES.md). Add tests for the change and its affected consumers.
3. Reconcile local work by source revision, patch and behavior. Keep separate worktrees for overlapping edits. Preserve the original index and working files until independent recovery and verification succeed.
4. Record review, checks, exact merged revision and environment evidence. Deploy the merged remote dev revision to development. Promote the tested change through main and verify the resulting remote main revision separately.
5. Retain a known-good revision and a reversible data plan. A source rollback alone cannot reverse a database migration or recover generated reports.

## When to Consider Another Private Repository

| Candidate | Evidence required before extraction | Contract to retain here |
| --- | --- | --- |
| Shared infrastructure | Multiple applications need the same independently administered modules, with separate access controls, release schedules and tested rollback. | Versioned module references, required inputs, output contracts and an integration test against the pinned version |
| Reusable workstation tooling | A second project consumes it, application-specific paths and credentials have been removed, and an independent maintainer can publish and recover signed or checksum-pinned releases. | A version pin, bootstrap entry point and project-specific skill and environment manifests |

Until those conditions hold, keep paths stable. Restrict production state, private backup archives and confidential operational material to protected storage. A private repository by itself does not provide secret management or disaster recovery.
