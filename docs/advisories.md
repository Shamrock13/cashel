# Software Advisories

Cashel compares a firewall's software version with published CVEs. It covers Cisco ASA, Cisco FTD, FortiGate (FortiOS) and Palo Alto (PAN-OS). The comparison runs on your server. Configs and versions are not sent anywhere.

Advisories never change the security score. The score is about the config, and an advisory is about the software.

## Outcomes

| Outcome | Meaning | What to do |
|---|---|---|
| Affected | The version is listed, and either the vendor says no special setup is needed or the config shows the affected feature. | Plan the upgrade. |
| Needs verification | The version is listed, but Cashel cannot confirm the conditions. | Read the vendor's advisory. |
| Unknown | The record does not say whether this release is affected. | Treat it as open, not as safe. |
| Not listed | The record says this release is not affected. | Nothing. |

CVEs in the CISA Known Exploited Vulnerabilities catalog always come first.

Cisco and Fortinet records do not list the conditions in a readable field, so matches for those vendors are always "Needs verification". For Palo Alto, Cashel can confirm one condition itself: a GlobalProtect portal or gateway in the config.

## Where the version comes from

| Vendor | Source in the config |
|---|---|
| Cisco ASA | `ASA Version 9.16(4)57` |
| Cisco FTD | `NGFW Version 7.4.1`. The `ASA Version` line of an FTD device is not its release, so it is not used. |
| FortiGate | The `#config-version=` header of a full backup |
| Palo Alto | Not in the file. A live SSH pull reads it from the device. |

When the version is missing, the result asks for it. You can also type it before the audit, or send `software_version` with `POST /api/v1/audit`. Enter the full release, such as `11.1.2-h3`, because fixes depend on the hotfix number.

## The data

| Source | Address |
|---|---|
| CVE Program records | `https://github.com/CVEProject/cvelistV5` |
| CISA known exploited list | `https://github.com/cisagov/kev-data` |

- The scheduler process updates the data once a day, and tries again after an hour if that fails.
- The first download is several hundred MB. Cashel reads it as a stream and keeps only firewall records, about 220 KB. Daily updates fetch only changed records. The full list is read again every 90 days.
- Only `github.com`, `codeload.github.com` and `raw.githubusercontent.com` are contacted, over HTTPS.
- A download that is incomplete, older than the current data, or much smaller than before is refused. The last good data stays in use, and the error shows under **Settings > Advisories**.
- A result made with data more than 7 days old carries a warning.
- Every result records the SHA-256 of the data and of each CVE record used. The hash shows that a file is unchanged. It is not a signature by the CVE Program or CISA.

Files are kept in `advisories/` beside the database. Set `CASHEL_ADVISORY_DIR` to move them.

## Servers without internet access

1. Set `CASHEL_ADVISORY_REFRESH=0`.
2. On a Cashel server with internet access, open **Settings > Advisories** and choose **Export file**.
3. On the offline server, choose **Import file**.

A file that is damaged or older than the current data is refused.

## Saved audits

An audit keeps the result it was saved with. **History > Advisories > Check again** compares that audit with today's data and lists new, revised and removed CVEs. It does not overwrite the saved result. If the audit had no result because the version was unknown, the first complete check is saved.

## API

| Request | Purpose |
|---|---|
| `POST /api/v1/audit` | The response includes `advisories`. Optional field: `software_version`. |
| `POST /api/v1/audit/<id>/advisories` | Check a saved audit against current data. |
| `GET /api/v1/advisories/status` | Age of the data and the last error. |

JSON exports include the full result. SARIF carries it in the run's `properties`, not as results. The advisory CSV is in the web page, the evidence bundle and `/archive/<id>/export?fmt=advisories`.

## Limits

- "Not listed" means that no record in the data names the release. It is not proof that the software is safe.
- Vendors sometimes publish on their own site before the CVE record is updated.
- Workarounds and features turned off on the device are not detected, except for GlobalProtect.
