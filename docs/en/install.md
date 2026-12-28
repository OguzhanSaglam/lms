# Installation

Both ways run the same image and the same code. The difference is high availability.

| | One server (Compose) | Kubernetes (Helm) |
|---|---|---|
| When | A pilot, up to 200 devices | More than 200 devices, or when downtime is not acceptable |
| Redundancy | None: if the server stops, the system stops | At least 2 copies of each service |

## 1. One server

You need Ubuntu 22.04 or later, or Debian 12, with 4 cores, 16 GB of memory, 200 GB of disk, Docker Engine and the Compose plugin. The server must reach the internet (Docker Hub, npm, Go modules) to build the image.

1. **DNS:** point `lms.example.com` (console) and `agent.example.com` (devices) to the server.
2. **Firewall:** open 443 (console) and 8443 (devices). For logs, open 514 and 6514 to the internal network only.
3. **Install:**

```bash
cd infra
LMS_LANG=en ./install.sh lms.example.com agent.example.com admin@example.com
```

`LMS_LANG` sets the language of the built-in rules, teams and notifications that are stored in the database. Choose it before the first start. Each user picks the console language for themselves.

4. Open `https://lms.example.com`. The password is on the `BOOTSTRAP_ADMIN_PASSWORD` line in `infra/.env`. You set up two-step sign-in the first time.
5. Back up `infra/secrets` somewhere safe. Without it, vault passwords cannot be opened and every device must be enrolled again. Move `update-key.pem` off the server into a vault. `ca-key.pem` has to stay, because the identity service uses it.

To use your own certificate, replace `infra/secrets/console.pem` and `console-key.pem`, then run `docker compose restart api-gateway siem`.

**Update:** put the new files in the same folder and run `./install.sh` again. Schema changes are applied automatically. **Roll back:** start the previous image, and if needed run `docker compose run --rm <service> migrate down <service>`.

**Backup:** every night, run `docker compose exec -T postgres pg_dumpall -U postgres | gzip > backup.sql.gz` and copy the `s3-data` volume. Try a restore at least once.

## 2. Kubernetes

1. **Infrastructure**, not part of the chart: PostgreSQL 16, Redis 7, Kafka 3.8 or later (3 brokers), OpenSearch 2.x, S3-compatible storage and ClamAV. Put their addresses in your values file.
2. **Image:** `docker build -t registry.example.com/lms:1.0.0 . && docker push registry.example.com/lms:1.0.0`
3. **Databases:** `infra/init-databases.sh` creates a separate user and database for each service. The `LMS_DATABASES` list is in `infra/docker-compose.yml`.
4. **Keys and secrets:**

```bash
CONSOLE_HOSTS=lms.example.com AGENT_HOSTS=agent.example.com lms init secrets
kubectl create namespace lms
kubectl -n lms create secret generic lms-app      --from-env-file=secrets/app.env
kubectl -n lms create secret generic lms-pam      --from-env-file=secrets/pam.env
kubectl -n lms create secret generic lms-identity --from-env-file=secrets/identity.env   # + BOOTSTRAP_ADMIN_EMAIL, BOOTSTRAP_ADMIN_PASSWORD
kubectl -n lms create secret generic lms-pki      --from-file=secrets/ca.pem --from-file=secrets/ca-key.pem --from-file=secrets/gateway.pem \
  --from-file=secrets/gateway-key.pem --from-file=secrets/console.pem --from-file=secrets/console-key.pem
kubectl -n lms create secret tls lms-tls --cert=fullchain.pem --key=privkey.pem
```

   Replace the database, Redis and S3 passwords in `app.env` with those of your own infrastructure.

5. **Install:** set `global.domain`, `global.agentDomain` and `global.language: en` in `production.yaml`, then run `helm install lms infra/helm/lms -n lms -f production.yaml`
6. Point `agent.example.com` to the IP address of the `agent-gateway-public` service. This traffic is mTLS, so do **not** put a load balancer that ends TLS in front of it.

## 3. Single sign-on and roles

1. **Entra ID or Keycloak:** create an OIDC app with the redirect address `https://lms.example.com/api/v1/auth/oidc/callback` and set `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`. Add the user in the console without a password. The accounts are linked at the first sign-in.
2. **Active Directory:** open Settings, then Directory. Only `ldaps://` is accepted. When a user is disabled or deleted in the directory, their open sessions end at once.
3. **Roles:** admin, technician, helpdesk, security, viewer, auditor and user are built in. Add your own in Settings, then Roles. A role applies to the whole organisation, one site or one group.

## 4. Agents

1. **Build the packages.** Push a tag such as `v1.0.0`. GitHub builds an MSI for Windows (x64 and ARM64), one PKG for macOS and the Linux files (x64 and ARM64), and adds them to the release page (`.github/workflows/release.yml`). To build on your own machine, use `infra/build-agents.sh 1.0.0` (Go 1.26), which creates the plain program files and not the packages.
2. **Code signing.** The packages are unsigned, so a manual installation shows an "unknown publisher" warning on Windows and an "unidentified developer" warning on macOS. Sign them before a wide rollout: with `signtool` on Windows, and on macOS by passing `SIGN_APP` and `SIGN_PKG` (Apple Developer ID) to `infra/agent/build-pkg.sh`.
3. **Create a code:** open Devices and choose Add device. The screen gives you the command for the system you pick, and the `ca.pem` file. One code can be used on many devices.
4. **Install on the device.** It also runs silently from Group Policy, SCCM, Intune or Jamf:

```bat
:: Windows, administrator command prompt
msiexec /i lms-agent-x64.msi /qn SERVER=https://agent.example.com:8443 CODE=CODE CA=C:\ca.pem
```

```bash
# macOS: write the setup.json that the console gives you, then install the package
sudo installer -pkg lms-agent.pkg -target /

# Linux
sudo ./lms-agent-linux-amd64 install --server https://agent.example.com:8443 --ca ca.pem --code CODE
```

   **Remote screen on macOS:** Apple leaves this permission to the user or an MDM. The user allows the LMS agent once under System Settings, Privacy & Security, in "Screen Recording" and "Accessibility". macOS 15 and later asks the user to confirm this again from time to time. Without it, the technician sees a message in the session that explains what to do.

5. **Updating agents:** sign the file with the update key, upload it under Software as an agent release, then deploy it. Upload the plain program file, not the MSI or PKG. If you code-sign the file, do that first. If the new version cannot reach the server, the agent goes back to the old one.

```bash
lms sign-agent infra/secrets/update-key.pem lms-agent-windows-amd64.exe 1.0.1 windows/amd64
```

6. **Branch content server**, for sites with 15 or more devices:

```bash
docker build --target lms-node -t lms-node .
docker run -d --name lms-node --restart unless-stopped -p 8384:8384 -v lms-node:/var/lib/lms-node -v $PWD/ca.pem:/ca.pem:ro lms-node \
  -server https://agent.example.com:8443 -ca /ca.pem -code CODE -lan-url https://dn-leeds.example.com:8384 -quota-gb 200
```

7. Start with a pilot group of 10 devices.

For phones and tablets, see [phones](phones.md).

## 5. Checklist

- [ ] Signing in with a company account and two steps works
- [ ] One pilot device of each operating system version enrolled and sent its inventory
- [ ] A patch scan and a software deployment worked in the pilot group
- [ ] The branch content server served a package on the local network
- [ ] Administrator actions appear in the audit log
- [ ] A backup was restored successfully
- [ ] A test log event became a security incident
