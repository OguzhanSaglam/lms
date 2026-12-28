# What works and what does not

Read sections 2 and 3 before you go live.

Three of the test sets run again on GitHub with every push: [server and console](https://github.com/OguzhanSaglam/lms/actions/workflows/ci.yml), [Windows and macOS agent](https://github.com/OguzhanSaglam/lms/actions/workflows/native.yml), [full installation](https://github.com/OguzhanSaglam/lms/actions/workflows/install.yml).

## 1. Working and tested

| Area | How it was tested |
|---|---|
| **One-server installation** | `install.sh` with the image from the `Dockerfile` and real Kafka 3.8, OpenSearch 2.17, S3 storage and ClamAV. Covers enrolment, package deployment, the EICAR scan and log search. Kafka, OpenSearch and Redis are restarted while in use, and no task or log is lost |
| **Kubernetes** | Helm installation and upgrade on a real cluster (kind), with the same checks |
| **Windows agent** | Installed from the MSI on Windows Server 2022, Windows Server 2025 and Windows 11 (ARM64), with the 12 steps below |
| **macOS agent** | Installed from the PKG on macOS 15 (Intel and Apple silicon) and macOS 26 (Apple silicon), with the same 12 steps |
| Sign-in: password with two steps, single sign-on (OIDC), LDAP sync | Browser, a mock OIDC provider, a real OpenLDAP server |
| Linux agent: enrolment, inventory, install and uninstall, self-update, removal | Real `.deb` packages, killing the process during a download, corrupting content on the way |
| Network isolation (Linux) | Real nftables rules and listeners in a separate network namespace |
| Remote support (Linux/X11): consent, screen, mouse, recording, playback | Virtual display and a browser |
| Package upload, malware scan, object storage | Real S3 storage (versitygw), real ClamAV and the EICAR test file |
| Branch content server | 50 devices asked for the same package and head office served one download |
| Patch waves and stopping, from vulnerability to fix, resolution times, approvals, SIEM correlation, privileged access, EDR, DLP, experience, mobile, reports, notifications | End-to-end tests (`internal/e2e`) with real PostgreSQL and Redis |
| iPhone and Android connector | Simulated phones: enrolment, certificates, profiles, apps, commands and wipe. Messages were compared with the protocol definitions that Apple and Google publish (on the development machine) |
| Every console page | `console/e2e/smoke.mjs`, at desktop and phone width |

**The 12 steps on Windows and macOS:** installation and service, inventory, policies, installing and removing software, system updates, detecting a threat and ending a process, changing the local administrator password, USB blocking, remote screen (asking for consent, picture, mouse and keyboard), network isolation, agent self-update, unenrolling and removal. These are virtual machines, so no real USB stick was plugged in. On macOS, USB blocking was tried with an external disk image, and the screen permission was set on the test machine instead of being granted by a user in System Settings.

## 2. Written, not tested in the real environment

| Topic | State | Before you go live |
|---|---|---|
| **Real iPhones and Android phones** | The connector is written, but has not been tried with a real phone | Your organisation gets the Apple certificate and the Google enrolment: see [phones](phones.md). Read Google's rule on in-house use first |
| **Windows 10, and Windows 11 on Intel or AMD** | Same MSI and same code, not tried separately on these versions | Put one device of each in your pilot group |
| **Signing of the agent packages** | The MSI and PKG are unsigned, so Windows and macOS show a warning when you install by hand | Sign them with your own code signing certificate ([installation](install.md), section 4) |
| **Kubernetes ingress and redundant infrastructure** | The cluster test connected directly to the services. Ingress and multi-copy Kafka and PostgreSQL were not tried | Try the ingress and the loss of one node on your own cluster |
| **Entra ID, Active Directory, MSRC, KEV/EPSS, SMTP, Teams, Slack** | Never connected to the real services | Try each one once with your own account |

## 3. Missing

| Topic | Note |
|---|---|
| Automatic enrolment with Apple Business Manager, volume app licensing (VPP) | Phones are enrolled one by one with a QR code |
| Remote macOS version upgrades on Apple silicon | Apple allows this only to the user, or to an MDM that the Mac is enrolled in. The agent shows the user a notification. Other Apple updates, such as Safari, are installed |
| Screen sharing on Wayland | X11 only |
| Kernel-level EDR sensor (ETW, minifilter, eBPF) | Processes are scanned every few seconds, so a very short one can be missed. This does not replace antivirus |
| WMI and Microsoft 365 log connectors | Send Windows logs to the HTTP input with Winlogbeat or NXLog |
| Self-service password reset, operating system deployment, ZTNA, multi-tenancy | On the roadmap |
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
