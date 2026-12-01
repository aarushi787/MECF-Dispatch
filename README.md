# MECF Equipment Operations

A two-account equipment request, approval, dispatch and custody prototype. It uses Node.js built-in SQLite; no package installation is required.

## Run

Requires Node.js 22.13 or later (for `node:sqlite`). Start the server:

```sh
node server.js
```

Open [http://localhost:3015](http://localhost:3015). In PowerShell, set `$env:PORT=3015` before `node server.js`. The running server stores records in `mecf.sqlite` in this folder.

## The two demo accounts

| Role | Email | Password |
| --- | --- | --- |
| Admin | `admin@mecf.org` | `MecfAdmin2026!` |
| Requester | `requester@mecf.org` | `MecfRequest2026!` |

The accounts are seeded the first time the database is created. Passwords are hashed with Node's scrypt before they are stored. Sessions are currently held in server memory and expire after 12 hours; restarting the server signs both users out.

## T&M equipment data

The app imports only the **T&M** worksheet from `List of full equipments.xls`. It contains 77 named equipment lines and 124 actual units: 57 lines marked Operational and 20 marked Not Procured. Operational stock is requestable only when the quantity is above zero; Not Procured and zero-quantity lines are blocked. The original quantity text from the sheet is retained for reference. The app does not import the workbook's other sheets.

`import-tm.js` is an idempotent importer for a temporary `tm-import.json` extracted from that worksheet. It tags imported equipment as `T&M` and ignores rows already imported by their generated serial. The source workbook is not modified.

## Implemented workflow

- Role-checked sign-in, Admin-only operations, and Requester access limited to their own requests.
- SQLite-backed equipment, requests, extensions, and audit records.
- Admin approval decisions with a mandatory approved return date, quantity, conditions, and a required reason for rejection or changes.
- Dispatch requires receiver details, a document reference, acknowledgement proof, and confirmation of required accessories.
- Requesters initiate a return; equipment stays in **Return Pending Confirmation** until Admin inspects it and records condition evidence.
- Extension submissions and Admin decisions preserve the original due date.
- Daily overdue escalation checks at 1, 3, 7, 15, and 30 days, recorded in the audit log. Critical items receive a daily Admin escalation entry.
- Priority indicators show Normal (24 hour), Urgent (4 hour), and Critical (1 hour) approval targets.

## Demo limits

The overdue checker runs at startup and hourly while the server process is running. It writes escalation events to the audit log; outbound email delivery, SMS, uploaded image storage, and recurring jobs that survive a stopped server are not configured. Handover/inspection evidence is recorded as a reference string, not uploaded proof. The local app is not yet deployed for access from another device.
