const jwt = require('jsonwebtoken');

const CERTIFICATES_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';
let cachedCertificates;
let certificatesExpireAt = 0;

function firebaseError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

async function getCertificates() {
  if (cachedCertificates && Date.now() < certificatesExpireAt) return cachedCertificates;

  let response;
  try {
    response = await fetch(CERTIFICATES_URL);
  } catch {
    throw firebaseError('Firebase token verification is temporarily unavailable.', 503);
  }
  if (!response.ok) {
    throw firebaseError('Firebase token verification is temporarily unavailable.', 503);
  }

  const certificates = await response.json();
  if (!certificates || typeof certificates !== 'object' || Array.isArray(certificates)) {
    throw firebaseError('Firebase token verification is temporarily unavailable.', 503);
  }
  const maxAge = response.headers.get('cache-control')?.match(/max-age=(\d+)/i);
  cachedCertificates = certificates;
  certificatesExpireAt = Date.now() + (Number(maxAge?.[1]) || 3600) * 1000;
  return cachedCertificates;
}

async function verifyIdToken(token, { requireEmailVerified = true } = {}) {
  const projectId = process.env.FIREBASE_PROJECT_ID;
  if (!projectId) throw firebaseError('Firebase authentication is not configured.', 503);
  if (typeof token !== 'string' || token.length > 12_000) {
    throw firebaseError('Firebase sign-in could not be verified.', 401);
  }

  const decoded = jwt.decode(token, { complete: true });
  if (!decoded || decoded.header.alg !== 'RS256' || typeof decoded.header.kid !== 'string') {
    throw firebaseError('Firebase sign-in could not be verified.', 401);
  }

  const certificates = await getCertificates();
  const certificate = certificates[decoded.header.kid];
  if (typeof certificate !== 'string') {
    throw firebaseError('Firebase sign-in could not be verified.', 401);
  }

  let claims;
  try {
    claims = jwt.verify(token, certificate, {
      algorithms: ['RS256'],
      audience: projectId,
      issuer: `https://securetoken.google.com/${projectId}`
    });
  } catch {
    throw firebaseError('Firebase sign-in could not be verified.', 401);
  }

  if (typeof claims.sub !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(claims.sub)
    || typeof claims.email !== 'string'
    || claims.firebase?.sign_in_provider === 'anonymous'
    || (requireEmailVerified && claims.email_verified !== true)) {
    throw firebaseError('Firebase sign-in could not be verified.', 401);
  }
  return claims;
}

module.exports = { verifyIdToken };
