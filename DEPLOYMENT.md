# Deployment

## Firebase setup

1. Enable Email/Password in Firebase Authentication and add the production hostname to Authorized domains.
2. Create the default Cloud Firestore database and enable Firebase Storage.
3. Deploy the restrictive rules from the project root:

   ```powershell
   firebase deploy --only firestore:rules,storage
   ```

4. Configure the Firebase web settings and a Firebase Admin service account in the deployment environment. The Admin identity needs only the Firestore and Storage permissions required by this application. Use `FIREBASE_SERVICE_ACCOUNT_JSON` for a protected secret value, or use the hosting platform's Application Default Credentials. Do not copy service-account credentials into the image, repository, frontend, or chat.
5. After the first account registers, promote the initial administrator by setting that user's `users/{Firebase UID}.role` field to `admin` in the Firebase Console. Subsequent role changes should use the admin panel.

Firestore and Storage rules deny client SDK access. Requests go through Express, which verifies Firebase ID tokens, checks roles and ownership, and accesses data with the Admin SDK. Keep the Firebase browser API key restricted to the required APIs and authorized domains; it is public configuration, not an Admin credential.

## HTTPS and environment

Set `NODE_ENV=production`, `PORT=3000`, `JWT_SECRET`, `MFA_ENCRYPTION_KEY`, `EMAIL_USER`, `EMAIL_APP_PASSWORD`, all required `FIREBASE_*` web configuration values, and Firebase Admin credentials. Use strong random secrets; do not bake credentials into the image. SecureCloud marks session cookies `Secure` in production, so serve it only over HTTPS.

If requests arrive through a reverse proxy, set `TRUST_PROXY` to the number of trusted proxy hops, `true` for one trusted hop, or a comma-separated list of trusted proxy addresses/subnets. Do not trust arbitrary client-controlled proxy headers. Configure the proxy to overwrite forwarded headers.

## Docker

Build from the project root and provide secrets at runtime:

```powershell
docker build -t securecloud .
docker run --name securecloud --env-file backend/.env -p 3000:3000 securecloud
```

The application has no MongoDB dependency or local persistent upload volume. Firestore and Firebase Storage hold application data. The `/api/health` endpoint checks Firestore readiness.

## CSRF

Session cookies use `SameSite=Strict`, which blocks ordinary cross-site cookie submission, but SameSite alone does not protect against a hostile origin on the same site (for example, a compromised sibling subdomain). Authenticated state-changing requests also require an `Origin` or `Referer` matching the request's exact origin. Cross-origin API access is disabled. Keep reverse-proxy host and protocol configuration accurate so this comparison uses the public HTTPS origin.
