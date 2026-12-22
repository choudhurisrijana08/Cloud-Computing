window.SecureCloudFirebaseReady = import('./firebase-client.js')
  .then(({ initializeSecureCloudFirebase }) => initializeSecureCloudFirebase())
  .catch(() => null);
