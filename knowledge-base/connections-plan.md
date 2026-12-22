# Connections delivery plan

1. Align the sidebar, list, groups, filters and wizard with the product vocabulary. Preserve API identifiers and deep links. Keep outbound integrations separate.
2. Derive health from credential presence, checked time and confirmed results. Keep missing, failed and untested states distinct. A paused scan schedule does not disable a connection.
3. Display concise repository names with their host and owner. Compare transport variants before creation. Mark possible duplicates for review without merging history or exposing embedded credentials.
4. Provide inventory categories, counts, search, group and status filters, paging, last successful scans and a route to existing management actions.
5. Show plan usage, setup guidance and explicit batch actions for new groups and connection tests. Keep existing group roles intact. Use the existing permission model.

## Verification

Test URL normalization, matching boundaries, state precedence, usage and selection. Verify the signed-in dev inventory against aggregate database counts. Check mobile width, category filters, empty search recovery and existing links. Use mocks for credential validation and group writes. Leave imported data unchanged.
