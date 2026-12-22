# SecureCloud

SecureCloud is a college project with a plain HTML/CSS/JavaScript frontend and a Node.js 20 + Express 4 backend. Firebase Authentication handles email/password credentials. Cloud Firestore stores application profiles, roles, MFA settings, OTP challenges, and activity; Firebase Storage stores private uploaded files. The backend verifies Firebase ID tokens and uses Firebase Admin credentials for server-side Firestore and Storage access. MongoDB is not used.

## Configure and run (Windows PowerShell)

Requirements: Node.js 20.19 or newer, a Firebase project with Email/Password Authentication, Cloud Firestore, and Firebase Storage enabled, and Gmail SMTP credentials for the SecureCloud sign-in OTP.

From the project directory:

```powershell
Set-Location "C:\Users\Subarna Choudhuri\OneDrive\Desktop\New folder\SecureCloud\backend"
Copy-Item .env.example .env
code .env
npm install
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
npm start
```

Set the generated values as `JWT_SECRET` and `MFA_ENCRYPTION_KEY` in `backend/.env`. Configure the Firebase web settings (`FIREBASE_API_KEY`, `FIREBASE_AUTH_DOMAIN`, `FIREBASE_PROJECT_ID`, `FIREBASE_STORAGE_BUCKET`, `FIREBASE_MESSAGING_SENDER_ID`, `FIREBASE_APP_ID`, and optionally `FIREBASE_MEASUREMENT_ID`) from Firebase Console. Set Firebase Authentication's password policy to require at least eight characters. The backend also needs Firebase Admin credentials: set `FIREBASE_SERVICE_ACCOUNT_JSON` to the service-account JSON in the ignored local `.env`, or set `GOOGLE_APPLICATION_CREDENTIALS` to a protected service-account file path. Never put Admin credentials in frontend files or send them in chat.

Set `EMAIL_USER` and `EMAIL_APP_PASSWORD` for the email OTPs sent during registration and after Firebase sign-in. Add `localhost` and your deployed hostname to Firebase Authentication's Authorized domains. The app is served at `http://localhost:3000`; Live Server alone cannot serve the API.

This project now starts with an empty Firestore user collection. Existing MongoDB records are not imported; create accounts again through Firebase Authentication. Promote the first administrator by setting `users/{Firebase UID}.role` to `admin` in the Firebase Console after the user registers. Client rules deny direct Firestore/Storage access; the Express server uses Admin SDK credentials and enforces authorization and file ownership.

## User flows

1. Register with email, password, full name, and username. SecureCloud emails a six-digit verification code; entering it verifies the email and signs the user in. If the Firebase Authentication identity was deleted but its SecureCloud profile remains, the same email can reclaim that profile after OTP verification.
2. Sign in with Firebase. SecureCloud sends a separate email OTP; if enabled, authenticator MFA or a one-time backup code is also required.
3. Use the dashboard to edit the profile, change the Firebase password, configure MFA, review activity, and upload/manage private files.
4. Admins can search users by name/username/email prefix, change roles, and disable or re-enable accounts. Disabled users and their existing app sessions are blocked.

Firebase Authentication applies its own protections against repeated invalid password attempts. App activity logs record events that reach SecureCloud, such as successful sign-in, email/MFA verification failures, password reset/change, and MFA changes; Firebase password-attempt telemetry remains in Firebase.

## API reference

| Method | Path | Auth required | Description |
|---|---|---|---|
| GET | `/api/health` | No | Firestore readiness |
| GET | `/api/config/firebase` | No | Public Firebase web configuration |
| POST | `/api/auth/firebase/register` | No | Create the Firestore profile and email a registration OTP |
| POST | `/api/auth/firebase/session` | No | Verify Firebase ID token and send the SecureCloud email OTP |
| POST | `/api/auth/verify-login` | No | Verify email OTP and, when enabled, authenticator/backup code |
| POST | `/api/auth/verify-registration` | No | Verify the registration email OTP and sign in |
| POST | `/api/auth/resend-otp` | No | Resend an eligible registration or sign-in code |
| POST | `/api/auth/change-password` | Yes | Record a recent-authenticated Firebase password change and refresh app session |
| POST | `/api/auth/logout` | Yes | Invalidate the app session |
| GET | `/api/user/me` | Yes | Get the current Firestore profile |
| PATCH | `/api/user/me` | Yes | Update the profile full name |
| GET | `/api/user/activity` | Yes | Get the latest ten account activity events |
| GET | `/api/user/admin/users?page=&limit=&search=` | Admin | Search and paginate users |
| PATCH | `/api/user/admin/users/:id/role` | Admin | Change a user's role |
| PATCH | `/api/user/admin/users/:id/status` | Admin | Disable or enable an account |
| POST | `/api/mfa/setup` | Yes | Create an authenticator setup secret and QR code |
| POST | `/api/mfa/enable` | Yes | Enable authenticator MFA and generate one-time backup codes |
| POST | `/api/mfa/backup-codes` | Yes | Regenerate backup codes after a valid authenticator code |
| POST | `/api/mfa/disable` | Yes | Disable authenticator MFA after a valid authenticator code |
| GET | `/api/files` | Yes | List the signed-in user's files |
| POST | `/api/files` | Yes | Upload one allowed file (multipart field `file`, up to 5 MB) |
| GET | `/api/files/:id` | Yes | Download an owned file from Firebase Storage |
| DELETE | `/api/files/:id` | Yes | Delete an owned file from Firebase Storage |

Authenticated state-changing requests require an exact same-origin `Origin` or `Referer`. File metadata is stored under `users/{uid}/files`; content is stored under the matching Firebase Storage UID path. Every file operation checks ownership server-side.

## Project files

- `frontend/` contains the plain HTML pages, CSS, Firebase browser SDK bridge, and IIFE-style app scripts.
- `backend/server.js` configures Express, Helmet/CSP, proxy trust, rate limits, health checks, routes, and static frontend hosting.
- `backend/config/firebaseAdmin.js` initializes the Firebase Admin SDK from protected credentials.
- `backend/services/firestoreStore.js` stores profiles, roles, OTP challenges, MFA state, activity, file metadata, and file content.
- `backend/services/firebaseTokenService.js` verifies Firebase ID tokens against Google's rotating signing certificates.
- `backend/controllers/`, `backend/routes/`, and `backend/middleware/` implement auth, profile/admin, MFA, private-file, session, and role checks.
- `firestore.rules` and `storage.rules` deny direct client access; deploy them with Firebase CLI.
- `Dockerfile`, `.dockerignore`, and `DEPLOYMENT.md` provide container and deployment guidance.

## Security notes

- Passwords are managed by Firebase Authentication and are never stored in Firestore. Deleting a Firebase Authentication identity does not delete its Firestore profile; re-registering the same email can reclaim that profile after OTP verification. Registration email verification codes are sent by SecureCloud and hashed before storage.
- Firestore is authoritative for application profile data, roles, disabled status, MFA settings, and SecureCloud session versions.
- TOTP secrets are encrypted with AES-256-GCM; backup codes and email OTPs are bcrypt-hashed in Firestore. Backup codes are displayed only when generated and consumed once.
- Session JWTs are in HttpOnly, SameSite=Strict cookies; production cookies are Secure. Password changes, reset completion, logout, and account disablement invalidate prior sessions.
- Uploaded files are restricted to PDF/PNG/JPEG/TXT, limited to 5 MB, signature-checked, stored under random object names, and never served from the static frontend.
- SameSite=Strict and exact same-origin checks protect authenticated mutations. The API does not enable cross-origin access.
- Firebase browser configuration is public; restrict the API key and authorized domains in Firebase Console. Keep Admin credentials private.

See [DEPLOYMENT.md](./DEPLOYMENT.md) for HTTPS, Firebase rules, service-account, and Docker setup.
#   C l o u d - C o m p u t i n g  
 