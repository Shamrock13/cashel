# Operations

This runbook covers day-to-day operations for a self-hosted Cashel deployment.

## Startup

Required before production use:

- `CASHEL_SECRET` set
- `CASHEL_KEY_FILE` present and persistent
- SQLite path on persistent storage
- Upload/report directories writable
- TLS reverse proxy configured
- Secure cookies enabled over HTTPS

Health endpoint:

```bash
curl -f http://localhost:5000/health
```

## Backups

Back up together:

- SQLite database
- `CASHEL_KEY_FILE`
- `SETTINGS_FILE`
- Reports/evidence bundles if they are compliance records

See [Persistent Volumes](deployment.md#persistent-volumes) for the commands. A plain `cp` of a running database can miss recent changes.

Test restore regularly. A restored database without the matching key file may not be able to decrypt stored scheduled credentials.

## Upgrades

Recommended process:

1. Stop new scheduled jobs.
2. Back up DB and key file.
3. Pull/build the new image.
4. Start one instance.
5. Check `/health`.
6. Run a small known-good audit.
7. Re-enable scheduled jobs.

## Retention

Define explicit retention for:

- Audit history
- Activity/auth logs
- Uploaded configs
- Generated reports
- Evidence bundles
- Webhook delivery records

For sensitive customer/MSP environments, shorter report retention plus external controlled evidence storage may be preferable.

## Scheduler Operations

Scheduled audits run in one process of their own, started by Gunicorn's master. The number of web workers does not matter.

- The process re-reads schedules every few seconds, so edits, pauses and deletes need no restart.
- Each due run is claimed in SQLite first. If two copies of Cashel share a database during a deployment, the run still happens once.
- A run that is up to 5 minutes late (for example after a restart) still starts. Later than that, it waits for its next slot.
- If the scheduler dies during an SSH pull, the run is repeated once. If it dies while saving or sending alerts, the schedule shows an error instead, and the error alert goes out if the schedule has one. The audit is not repeated, to avoid duplicate records and alerts.
- At most 3 scheduled audits run at the same time.

To run the scheduler as a separate container or service, set `CASHEL_SKIP_SCHEDULER=1` on the web service and run `python -m cashel.scheduler_service` with the same environment and data volume.

### Health endpoints

| Endpoint | Use | Meaning |
|---|---|---|
| `/livez` | Container liveness probe | `200` while the web server answers |
| `/health/scheduler` | Monitoring and alerts | `503` when the scheduler has not checked in for 60 seconds |
| `/health` | Summary | `scheduler_running` shows the real state |

Point an uptime monitor at `/health/scheduler`. Scheduled audits can stop while the web page still works. Signed-in users see the last check-in and the last successful run on the Schedules page.

## SSH Host Keys

By default Cashel saves the first host key each device shows, in `known_hosts` beside `CASHEL_KEY_FILE`, and refuses the device if the key changes later. No password is sent in that case. After replacing a device, remove its old key:

```bash
ssh-keygen -f /data/known_hosts -R 10.0.0.1
```

For a device on another port, use `'[10.0.0.1]:2222'`.

The old **Auto-add (lab only)** setting, which accepted any key, is gone. Installs that used it now use the default. If you rebuild a lab device, remove its old key as shown above.

## Incident Response

If secrets may be exposed:

1. Rotate local passwords/API keys.
2. Rotate webhook and SMTP secrets.
3. Rotate OIDC client secret after SSO exists.
4. Decide whether `CASHEL_SECRET` must be rotated and accept session invalidation.
5. Do not rotate `CASHEL_KEY_FILE` without a decrypt/re-encrypt migration.

If reports or configs leak:

1. Treat them as sensitive network architecture disclosure.
2. Identify affected devices/customers.
3. Review generated evidence bundles and exports.
4. Rotate device credentials if configs include secrets.
5. Remove artifacts from storage and backups according to policy.

## Monitoring

Monitor:

- Failed logins and invalid API-key events
- Audit failures
- Scheduled run failures
- PDF generation failures/timeouts
- Webhook/syslog delivery failures
- Disk usage for reports and uploads
- SQLite backup success

