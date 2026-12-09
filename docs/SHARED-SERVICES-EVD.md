# Shared Services EVD

In FastPAS PowerShell, sign in with a Shared Services profile and open
**Telemetry and Reports → Read-only reports and inspection → Shared Services EVD**.
Leave the optional regex blank for all visible safes or enter a pattern such as
`^(Finance-Prod|Payroll-Prod)$`. The regex applies to safes, safe members,
accounts, object properties, requests, activity, recordings and imported events
with a matching safe name. PAM identity and platform datasets retain their own
visibility scope.

Each run creates a separate folder under `output/shared_services_evd/` (or
under the directory passed to `-OutputPath`). The folder contains UTF-8 CSVs
for safes, members, account metadata, scalar platform properties, PAM users,
groups, group members, requests and the confirmations embedded in requests.
It also collects account activity (`Log.csv`), target platforms, PSM session
recording metadata, and SRS Master Policy rotation and verification settings
where the tenant accepts the endpoint. Account activity uses one read per
matching account, so a broad report can take longer on a large tenant.
Account content and recording files are outside the export. Keep the folder access-controlled
because it contains entitlement and account metadata.

`Coverage.csv` and `manifest.json` report the collection status for all 14
legacy EVD output types plus platforms and recordings. Exported means the collector completed for its visible
scope. Partial means some rows or source coverage may be missing. Unavailable
means collection failed. Interrupted identifies any remaining datasets after
an unexpected report error. NotCollected identifies data without a source for
the run, including the legacy Vault locations and managed Vault ITA log.
PAM users and groups can differ from the full Identity directory.

To include cloud audit events, supply `AuditExportPath` (or set
`FASTPAS_EVD_AUDIT_EXPORT` for repeated runs) to a UTF-8 Audit Service JSON
export with a top-level `data` array. If your collector exports one page at a
time, combine the pages' event arrays first. Event IDs are deduplicated within
the input. This adds available events to `Events.csv`. Per-account activities
and imported Audit Service events each cover different parts of the native
Vault log. The SRS policy API covers rotation/verification settings and can
differ from legacy policy exceptions.

To load SQL Server 2017 or later, place the output folder where the SQL Server
bulk-load security context can read it. Open `Load-SqlServer.sql` in the
destination database, set `@ImportFolder`, and execute the script with
permissions to create a schema and tables and bulk load files. It creates a
new schema for the run with text staging columns, includes the Coverage table,
and rolls back on SQL errors or row count mismatches. Inspect the Coverage
table before using a dataset as a complete snapshot. Existing EVD tables
and queries require a separate, validated column and ID mapping.
