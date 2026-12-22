const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { authenticator } = require('otplib');
const QRCode = require('qrcode');
const asyncHandler = require('../middleware/asyncHandler');
const requireAuth = require('../middleware/auth');
const dataStore = require('../services/dataStore');
const { encryptSecret, decryptSecret } = require('../services/mfaCrypto');
const activityService = require('../services/activityService');

const router = express.Router();
const mfaLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many authenticator attempts. Please try again later.' }
});

async function createBackupCodes() {
  const codes = Array.from({ length: 10 }, () => {
    const raw = crypto.randomBytes(8).toString('hex').toUpperCase();
    return `${raw.slice(0, 8)}-${raw.slice(8)}`;
  });
  return {
    codes,
    hashes: await Promise.all(codes.map((code) => bcrypt.hash(code, 12)))
  };
}

function invalidCode() {
  const error = new Error('Enter a valid six-digit authenticator code.');
  error.status = 400;
  return error;
}

router.use(requireAuth, mfaLimiter);

router.post('/setup', asyncHandler(async (req, res) => {
  const user = await dataStore.getUser(req.authUser.uid);
  if (!user) throw Object.assign(new Error('Your account could not be found.'), { status: 404 });
  const secret = authenticator.generateSecret();
  await dataStore.updateUser(user.uid, { mfaPendingSecret: encryptSecret(secret) });
  const uri = authenticator.keyuri(user.email, 'SecureCloud', secret);
  const qrCode = await QRCode.toDataURL(uri, { width: 220, margin: 1 });
  res.json({ qrCode, secret });
}));

router.post('/enable', asyncHandler(async (req, res) => {
  const code = req.body.code;
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) throw invalidCode();
  const user = await dataStore.getUser(req.authUser.uid);
  if (!user?.mfaPendingSecret) {
    const error = new Error('Start authenticator setup before enabling MFA.');
    error.status = 400;
    throw error;
  }
  const secret = decryptSecret(user.mfaPendingSecret);
  if (!authenticator.check(code, secret)) throw invalidCode();
  const { codes, hashes } = await createBackupCodes();
  await dataStore.updateUser(user.uid, {
    mfaSecret: user.mfaPendingSecret,
    mfaPendingSecret: null,
    mfaEnabled: true,
    backupCodeHashes: hashes
  });
  await activityService.record(user, 'mfa-enabled', req);
  res.json({ message: 'Authenticator MFA is enabled.', backupCodes: codes });
}));

router.post('/backup-codes', asyncHandler(async (req, res) => {
  const code = (req.body || {}).code;
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) throw invalidCode();
  const user = await dataStore.getUser(req.authUser.uid);
  if (!user?.mfaEnabled || !user.mfaSecret
    || !authenticator.check(code, decryptSecret(user.mfaSecret))) throw invalidCode();
  const { codes, hashes } = await createBackupCodes();
  await dataStore.updateUser(user.uid, { backupCodeHashes: hashes });
  res.json({ message: 'Backup codes have been regenerated.', backupCodes: codes });
}));

router.post('/disable', asyncHandler(async (req, res) => {
  const code = req.body.code;
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) throw invalidCode();
  const user = await dataStore.getUser(req.authUser.uid);
  if (!user?.mfaEnabled || !user.mfaSecret) {
    const error = new Error('Authenticator MFA is not enabled.');
    error.status = 400;
    throw error;
  }
  if (!authenticator.check(code, decryptSecret(user.mfaSecret))) throw invalidCode();
  await dataStore.updateUser(user.uid, {
    mfaEnabled: false,
    mfaSecret: null,
    mfaPendingSecret: null,
    backupCodeHashes: []
  });
  await activityService.record(user, 'mfa-disabled', req);
  res.json({ message: 'Authenticator MFA is disabled.' });
}));

module.exports = router;
