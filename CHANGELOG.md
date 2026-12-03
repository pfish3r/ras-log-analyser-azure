# Feature changelog

## v1.4.2

- View in full log now opens a contained, scrollable viewer at the selected entry, highlighted in context. Browse adjacent sections, jump to a line or return to the selected entry without changing analysis filters.

## v1.4.1

- Added a dedicated bundle search results list with server, archive path, matching-entry counts and View matches buttons. Results appear during the search and open the matching entries directly. All matching entries, including information entries, offer View in full log for surrounding context.

## v1.4.0

- Added bundle-wide text search with progress, highlighted matching logs, matching-entry counts and filtered drilldown across all servers and dates.

## v1.3.4

- Increased the cumulative expanded bundle inspection allowance from 2 GiB to 8 GiB, including nested archives. Compressed uploads and individual entries remain limited to 1 GiB. Larger bundles require additional temporary disk space for extracted logs and analysis indexes.

## v1.3.0

- Added a Stats page with aggregate browser and upload sessions, uploaded and processed MB, accepted individual files and bundles, and logs indexed. Counters persist alongside the issue database.

## v1.2.4

- Uploads show transfer progress and a separate analysis indicator. Bundle indexing runs in the background with completed-log progress, running totals and a live top-five error ranking. Bundle login counts use controller logs only.

## v1.2.3

- Opening a support bundle displays automatic all-server, all-date summary cards. A top-five ranking shows each log’s server, archive path and error count; select a ranked log to inspect its errors. Individual analysis retains its own selected-range cards.

## v1.2.2

- Uploaded log results now show five summary cards for events, successful and failed logins, errors, and distinct users and hosts in the selected date range.

## v1.2.1

- The bundle inventory subtly highlights controller, vdiagent, gateway and tsagent filenames in all three themes.

## v1.2.0 — 13 November 2026

- Individual uploads are parsed once into a temporary SQLite index. Search, file/date/severity filters, pagination and full-log navigation query that index. Opening a bundle log builds its index on demand; selecting the same log again reuses it.
- Each investigation shows its one-hour expiry in the browser's local time. **Clear investigation** removes that investigation's index and extracted files. Expired investigations are swept every 15 seconds while the service is running. Active reads finish before deletion.
- **Parsing settings → Restore defaults** loads the release's shipped error phrases and activity rules into the editor. Select **Save and apply** to use them for newly indexed files.
- Temporary indexes use the server's temporary disk. Allow headroom above the upload size for parsed rows, search indexes and SQLite working space. The service supports up to 16 active investigations, including up to three open bundles.

## Earlier 1.1 releases

- Docker deployment with a persistent shared issue library, settings and backups.
- Azure HTTPS setup, partner guide, session disclaimer, theme selection and numeric release display.
- Support for 1 GiB uploads and nested RAS archives, with oversized ZIP performance captures skipped during inspection.
