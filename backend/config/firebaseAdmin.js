const { applicationDefault, cert, initializeApp } = require('firebase-admin/app');
const { getFirestore: getFirestoreForApp } = require('firebase-admin/firestore');
const { getStorage } = require('firebase-admin/storage');

let app;

function getAdminApp() {
  if (app) return app;
  const projectId = process.env.FIREBASE_PROJECT_ID;
  if (!projectId) throw new Error('FIREBASE_PROJECT_ID must be configured.');

  let credential;
  if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    let serviceAccount;
    try {
      serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    } catch {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON must contain valid service-account JSON.');
    }
    if (serviceAccount.project_id !== projectId || !serviceAccount.client_email || !serviceAccount.private_key) {
      throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON must match FIREBASE_PROJECT_ID and include valid credentials.');
    }
    credential = cert(serviceAccount);
  } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS
    || process.env.K_SERVICE
    || process.env.GAE_ENV
    || process.env.FUNCTION_TARGET) {
    credential = applicationDefault();
  } else {
    throw new Error('Firebase Admin credentials are missing. Generate a private key in Firebase Console > Project settings > Service accounts and set its JSON in backend/.env as FIREBASE_SERVICE_ACCOUNT_JSON. The browser API key is not an Admin credential.');
  }

  app = initializeApp({
    credential,
    projectId,
    storageBucket: process.env.FIREBASE_STORAGE_BUCKET
  }, 'securecloud');
  return app;
}

function getFirestore() {
  return getFirestoreForApp(getAdminApp());
}

function getStorageBucket() {
  if (!process.env.FIREBASE_STORAGE_BUCKET) {
    throw new Error('FIREBASE_STORAGE_BUCKET must be configured.');
  }
  return getStorage(getAdminApp()).bucket();
}

module.exports = { getAdminApp, getFirestore, getStorageBucket };
