# Connecting iPhone and Android

Phones are not managed by the agent. They use Apple's and Google's own management protocols, so your organisation needs a certificate from Apple and an enterprise enrolment from Google. Both are issued to your organisation and cannot be shipped with LMS.

## 1. What both need

- The console address (`PUBLIC_URL`) must be reachable from the internet and use a **publicly trusted certificate**, for example from Let's Encrypt. Phones do not trust the internal certificate that the installer creates.
- The server must reach `api.push.apple.com`, `androidmanagement.googleapis.com` and `oauth2.googleapis.com` on port 443.
- The account that sets up the connection needs `mdm.manage` for the whole organisation.

## 2. iPhone and iPad

Apple requires the push certificate request to be signed with an **MDM vendor certificate**. An organisation that runs its own server takes on the vendor role as well.

1. Ask Apple to enable the "MDM CSR" option in your developer account. The MicroMDM guide says this needs an Enterprise Developer account. Apple decides on each request.
2. Get the vendor certificate and use it to sign the push certificate request. The `mdmctl` tool does this: [MicroMDM quick start](https://github.com/micromdm/micromdm/blob/v1.8.0/docs/user-guide/quickstart.md).
3. Upload the signed request to [identity.apple.com/pushcert](https://identity.apple.com/pushcert) and download the certificate. Use **a company Apple account, not a personal one**. The certificate is renewed every year with the same account. If you use another account, every phone must be enrolled again.
4. In the console, open Settings, then Mobile connection, then Upload certificate. Paste the certificate and the private key as PEM. If the key has a password, remove it first with `openssl rsa -in PushCertificatePrivateKey.key -out push-key.pem`.

If you have your own signing tool, LMS can create the key: choose Download certificate request and sign that file. You are then not asked for the key when you upload the certificate.

The console warns you 30 days before the certificate expires.

**Enrolling a phone:** open Mobile and choose Enrol device. The employee scans the QR code with the camera and installs the downloaded profile in Settings. The link is valid for 24 hours and works on one device.

## 3. Android

> **Read the terms of use first.** Google offers the Android Management API to vendors that sell device management to other organisations, and says that solutions used only in-house are not allowed: [permissible usage](https://developers.google.com/android/management/permissible-usage). The initial quota is 500 devices and needs a justification. If you will use LMS only in your own organisation, ask Google for approval before you enrol.

1. Create a project in [Google Cloud](https://console.cloud.google.com) and enable the **Android Management API**.
2. Create a service account with the **Android Management User** role and download its JSON key.
3. In the console, open Settings, then Mobile connection, then Add service account, and paste the file. LMS tries the key with Google at once.
4. The button that starts the enterprise enrolment opens Google's page. When you approve with the company's Google account, you return to LMS. The link is valid for one hour.

**Enrolling a phone:** open Mobile and choose Enrol device. For a company phone, reset it, tap an empty area of the first screen six times and scan the QR code. On a personal phone, open the link. Only the work profile is managed.

## 4. What you can do

| | iPhone and iPad | Android |
|---|---|---|
| Wi-Fi, email and restriction profiles | Yes | Yes |
| VPN | IKEv2 profile | Installs the VPN app you choose and can keep it always on |
| Install and remove apps | App Store, the user approves | Google Play, silently |
| Lock, refresh details | Yes | Yes |
| Clear or reset the passcode | Yes | Yes |
| Restart, lost mode | Supervised devices only | Company phones only |
| Unenrol | Removes what the company installed | Removes the work profile, or resets a company phone |
| Wipe | Yes | Only the work profile on a personal phone |

## 5. Limits

- **Not tested on a real phone.** The connector follows the protocol definitions that Apple and Google publish and was tested with simulated phones. Try one phone of each model before you roll it out.
- There is no automatic enrolment through Apple Business Manager and no volume app licensing (VPP). Supervised mode needs Apple Configurator.
- The service account key, the push certificate key and the key that signs phone certificates are stored encrypted in the database.
