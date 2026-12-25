# What works and what does not

Read sections 2 and 3 before you go live.

## 1. Working and tested

| Area | How it was tested |
|---|---|
| Installer, 20 services, console over HTTPS | `install.sh` was run with real Docker Compose. The database and Redis were stopped and started again, and the services recovered by themselves |
| Sign-in: password with two steps, single sign-on (OIDC), LDAP sync | Browser, a mock OIDC provider, a real OpenLDAP server |
| Linux agent: enrolment, inventory, install and uninstall, self-update, removal | Real `.deb` packages, killing the process during a download, corrupting content on the way |
| Network isolation (Linux) | Real nftables rules and listeners in a separate network namespace |
| Remote support (Linux/X11): consent, screen, mouse, recording, playback | Virtual display and a browser |
| Package upload, malware scan, object storage | MinIO built from source, real ClamAV and the EICAR test file |
| Branch content server | 50 devices asked for the same package and head office served one download |
| Patch waves and stopping, from vulnerability to fix, resolution times, approvals, SIEM correlation, privileged access, EDR, DLP, experience, mobile, reports, notifications | End-to-end tests (`internal/e2e`) with real PostgreSQL and Redis |
| Every console page | `console/e2e/smoke.mjs`, at desktop and phone width |

## 2. Written, not tested in the real environment

| Topic | State | Before you go live |
|---|---|---|
| **Windows and macOS agent** | Compiles, has never been run on those systems | Try enrolment, patch scan, MSI install, isolation and remote screen on a virtual machine. This is the largest unknown |
| **Kafka** | Tests used an in-process stand-in. The Compose settings were not tried with the real image | After `install.sh`, check its health with `docker compose ps` and enrol one device |
| **OpenSearch** | The protocol was tested against a mock server | Connect one log source and try the log search |
| **The image from the `Dockerfile`** | GitHub Actions builds it on every push, but a full installation has not been run with it. The installer test used the same binary and console on another base image | The first `install.sh` run tests this |
| **Kubernetes** | Helm templates were checked against the Kubernetes 1.30 schemas, not installed | Install on a test cluster |
| **Entra ID, Active Directory, MSRC, KEV/EPSS, SMTP, Teams, Slack** | Never connected to the real services | Try each one once with your own account |

## 3. Missing

| Topic | Note |
|---|---|
| Apple MDM and Android Enterprise protocols | The mobile section handles enrolment, profiles and commands, but talks to devices with its own simple protocol. Managing real phones needs an Apple MDM certificate, a Google enterprise enrolment and a connector |
| Screen sharing, local administrator password change and USB blocking on macOS | Need Apple permissions and a signed app |
| Screen sharing on Wayland | X11 only |
| Kernel-level EDR sensor (ETW, minifilter, eBPF) | Processes are scanned every few seconds, so a very short one can be missed. This does not replace antivirus |
| WMI and Microsoft 365 log connectors | Send Windows logs to the HTTP input with Winlogbeat or NXLog |
| Self-service password reset, operating system deployment, ZTNA, multi-tenancy | On the roadmap |
| English in the agent | The dialogs that the agent shows on the employee's screen are in Turkish only |
| External penetration test | Have an independent team do one before you go live |

## 4. Measurements

Taken on 25 December 2026 on one virtual machine with 2 cores and 8 GB of memory. The load generator, all services, PostgreSQL and Redis shared that machine, and Kafka was an in-process stand-in.

| Test | Result |
|---|---|
| 2,000 devices checking in every minute (90 times more often than in normal use) | p50 2.8 ms, p95 15.7 ms, p99 27.6 ms |
| Memory of all 20 services together | 520 MB |
| Log input at 16,000 records per second (552 GB a day) | p95 18 ms, no errors |
| Log input at 40,000 records per second | p95 90 ms, no errors |
| 30 remote sessions at the same time | All completed, none received another session's picture |

- In the 2,000-device test, 8 devices hit the rate limit during enrolment and gave up. The agent now retries 40 times instead of 10. The test was not repeated after that change.
- The log figures show input only. Indexing in OpenSearch and writing to a real Kafka disk must be measured separately.

## 5. Security scenarios

All of these are refused, and `internal/e2e` checks them on every run: forged and expired device certificates, enrolment codes used twice, retired devices, a technician acting on another site, granting a permission you do not hold, packages changed on the way, malware, unsigned agent updates, reused two-step codes, stolen refresh tokens, disabled accounts, screen capture before the user agrees, approving your own access request, and editing or deleting audit records.
