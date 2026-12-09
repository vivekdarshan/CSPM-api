# CSPM API and worker

A modular monolith: one FastAPI application, plus a separate worker process that runs scans. They share the same code.

## Run locally

Set up the database first (see `../CSPM-database/README.md`). That also creates this folder's `.env`. Then run the API and the worker in separate terminals:

```powershell
uv run uvicorn app.main:app --reload
```

```powershell
uv run python -m app.worker.main
```

- API documentation: http://localhost:8000/docs
- Scans stay **queued** until a worker is running.

## Layout

| Path                      | Contents                                                           |
| ------------------------- | ------------------------------------------------------------------ |
| `app/core/`               | Database sessions, sign-in, permissions, audit log, errors         |
| `app/modules/`            | Endpoints: `auth`, `organization`, `cloud_accounts`, `security`    |
| `app/aws/`                | Read-only actions, AssumeRole sessions, connection checks          |
| `app/scanning/collectors` | Reads AWS resources                                                |
| `app/scanning/rules/`     | The 10 checks: their logic and guidance                            |
| `app/scanning/engine.py`  | Runs the checks and saves the results                              |
| `app/worker/`             | Claims scans and queues the scheduled ones                         |

## Sign-in and roles

- Passwords are hashed with Argon2id. Repeated failed sign-ins are blocked for 15 minutes.
- Access tokens last 15 minutes. The browser keeps them in memory only.
- Refresh tokens are in an `HttpOnly`, `SameSite=Strict` cookie and are replaced on each use. Reusing an old one ends the session. The database only stores their hashes.
- The frontend and API must be on the same site, such as `app.example.com` and `api.example.com`. Otherwise the browser won't send the cookie.
- Roles and permissions are read from the database on every request, so changes apply at once.

| Role             | Can do                                               |
| ---------------- | ---------------------------------------------------- |
| Owner            | Everything, including managing owners                |
| Administrator    | Accounts, members and audit log, but not owners      |
| Security Analyst | View, run scans and triage findings                  |
| Read-only User   | View only. No audit log or member list.              |

There's no screen for inviting people yet. `POST /api/v1/invitations` returns a one-time token to share privately. The person joins with `POST /api/v1/auth/invitations/accept`.

## Connecting AWS

1. Set `AWS_PRINCIPAL_ACCOUNT_ID` in `.env` to your platform's AWS account ID.
2. Give the API and worker credentials in that account through the standard AWS chain. Use an instance or task role in production, and `aws sso login` locally. **Don't put access keys in `.env`.** Their only AWS permission should be:

   ```json
   {
     "Effect": "Allow",
     "Action": "sts:AssumeRole",
     "Resource": "arn:aws:iam::*:role/*"
   }
   ```

3. Restart both, then choose **Connect account** in the app.

How it's kept safe:

- **External ID:** the server creates a unique one for each connection. It works once and expires after 24 hours if unused. The connection test also checks that AWS refuses a missing or wrong external ID.
- **Permissions:** `app/aws/permissions.py` is the only list of allowed actions. It creates the CloudFormation template and the session policy sent with every AssumeRole call. Sessions are limited to those actions even if the customer's role allows more.
- **Sessions:** 15 minutes for a connection test. Scans use 30-minute sessions that are renewed as needed. Credentials are only kept in memory.
- **Audit log:** records setups, connection tests, connections, changes, disconnections, and each time a scan assumes a role. The session name in those scan entries also appears in the customer's CloudTrail.

GovCloud and AWS China aren't supported. They need a platform account of their own.

## Scanning

A scan is a row in `scan_runs`, which is also the job queue. Workers claim scans with `SKIP LOCKED` and a lease. If a worker crashes, its scan is retried up to three times. Results that arrive late from a replaced worker are discarded. Connected accounts are scanned every 24 hours.

Discovery covers EC2 (instances, security groups and EBS volumes), S3, RDS, IAM (users and roles) and CloudTrail. It reads every page, slows down when AWS throttles it, and scans all enabled regions or only those you choose. S3, IAM and CloudTrail are always included.

| If...                                            | Then...                                                             |
| ------------------------------------------------ | ------------------------------------------------------------------- |
| A resource is missing and its list was complete  | It's marked `deleted` and its findings are resolved                 |
| A resource is missing but its list failed        | Nothing changes                                                     |
| Its region is no longer scanned                  | It's marked `not_visible`. Its findings close, but not as fixed.    |
| A setting can't be read                          | The check is `unknown`: it never passes or resolves a finding       |
| Anything couldn't be read                        | The scan is `partial`                                               |

### Scan progress (job-status API)

| Endpoint                     | Returns                                          |
| ---------------------------- | ------------------------------------------------ |
| `GET /api/v1/scans/{id}`     | One scan's status and live progress              |
| `GET /api/v1/scans?active=true` | Queued and running scans in every account     |

The frontend polls these every 2 seconds while a scan runs, and every 15 seconds otherwise. `progress` contains:

- the phase: `queued`, `connecting`, `discovering`, `evaluating`, `saving` or `finished`
- service and region lists read
- resources discovered
- checks evaluated
- failed checks so far

The percentage comes from finished steps, not from time. The worker saves progress at most once a second, and only while it holds the scan's lease. `stalled` means the worker stopped reporting. Another worker resumes the scan when its lease runs out.

WebSockets or server-sent events can replace the polling later without changing the progress data.

`last_discovery_at` only changes when every list is complete. `discovery_scopes` keeps the last success for each resource type and region.

## The 10 checks

They use fixed rules only: no AI, and no network calls while deciding.

| Check                     | Severity                                               | CIS v3   |
| ------------------------- | ------------------------------------------------------ | -------- |
| S3 public access          | Critical if public, medium if blocked, otherwise low   | 2.1.4    |
| S3 default encryption     | Medium                                                 |          |
| S3 versioning             | Low                                                    |          |
| SSH open to any address   | High, medium or low, depending on what uses the group  | 5.2, 5.3 |
| RDP open to any address   | Same as SSH                                            | 5.2, 5.3 |
| EBS volume encryption     | Medium                                                 |          |
| RDS public access         | Critical, high or medium, depending on network rules   | 2.3.3    |
| RDS storage encryption    | Medium                                                 | 2.3.1    |
| IAM user without MFA      | High. Users with no console password don't apply.      | 1.10     |
| CloudTrail logging        | High                                                   | 3.1      |

Exposure is separate from severity:

| Exposure    | Meaning                                                                                |
| ----------- | -------------------------------------------------------------------------------------- |
| `confirmed` | Everything this check considers was read, and it's public                              |
| `likely`    | It looks public, but something we don't read could block it                            |
| `potential` | A setting is unsafe, but the check found no open route now                             |
| `unknown`   | There isn't enough data to decide                                                      |

For S3, the check combines the bucket policy, ACL, object ownership, and Block Public Access for the bucket, account and organisation. Member accounts can't read resource control policies, so a public bucket in an AWS organisation is `likely`, not `confirmed`.

If a suppressed finding's severity or exposure gets worse, it reopens.

**What the checks don't cover:** S3 access points, route tables, network ACLs, load balancers, RDS proxies, and other ways to reach a resource. "No exposure found" doesn't prove that something is private.

**Compliance:** the checks cover 7 of the 62 CIS controls. The other automated controls are **not assessed**, and never count as passes. A control only passes if every connected account had the data it needed.

## API contract

FastAPI generates `openapi.json`, and the frontend's TypeScript types are generated from that. After changing an endpoint, run this here:

```powershell
uv run python -m scripts.export_openapi
```

Then run this in `CSPM-frontend`:

```powershell
pnpm api:types
```

A test fails if `openapi.json` is out of date. Asset `configuration` isn't described in OpenAPI, so update its types in `CSPM-frontend/src/types/cspm.ts` by hand.

## Tests

```powershell
uv run pytest
```

Start the local database first. Tests rebuild a separate `cspm_test` database each time and never use your development data. AWS is simulated with moto. moto doesn't check trust policies, so the external ID tests use a stand-in for AWS. **Test against a real AWS account before release.**

## Before production

- Set `ENVIRONMENT=production` and use HTTPS. This makes the cookie HTTPS-only and turns off `/docs`.
- Keep `JWT_SECRET` and the database URLs in a secrets manager. The worker doesn't need `JWT_SECRET` or `API_DATABASE_URL`.
- Behind a load balancer, start uvicorn with `--proxy-headers --forwarded-allow-ips=<balancer IP>`. Otherwise everyone shares one sign-in limit.
- Limit requests at the load balancer, especially to `/auth/register`.
- Still to build: email verification, password reset, MFA and SSO for your own users, email/Slack/Teams alerts, a members screen, and clean-up of old sessions.
