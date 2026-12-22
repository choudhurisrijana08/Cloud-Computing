const bcrypt = require('bcrypt');
const crypto = require('crypto');
const dataStore = require('./dataStore');
const emailService = require('./emailService');

const OTP_LIFETIME_MS = 5 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_ATTEMPTS = 5;

function createCode() {
  return crypto.randomInt(100000, 1000000).toString();
}

function httpError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

async function createOtp(user, purpose = 'login', rememberMe = false, firebaseUid) {
  await dataStore.deleteOtps(user.uid || user.id, purpose);
  const code = createCode();
  const now = new Date();
  const challengeData = {
    userId: user.uid || user.id,
    purpose,
    codeHash: await bcrypt.hash(code, 10),
    attempts: 0,
    rememberMe,
    expiresAt: new Date(now.getTime() + OTP_LIFETIME_MS),
    lastSentAt: now
  };
  if (firebaseUid) challengeData.firebaseUid = firebaseUid;
  const challenge = await dataStore.createOtp(challengeData);

  try {
    await emailService.sendOtp(user.email, code, purpose);
  } catch (error) {
    await dataStore.deleteOtp(challenge.id);
    throw error;
  }
  return challenge;
}

async function resendOtp(challengeId) {
  const challenge = await dataStore.getOtp(challengeId);
  if (!challenge || !['login', 'registration'].includes(challenge.purpose)) {
    throw httpError('This verification request is no longer available. Please start again.', 400);
  }
  if (Date.now() - new Date(challenge.lastSentAt).getTime() < RESEND_COOLDOWN_MS) {
    throw httpError('Please wait a minute before requesting another code.', 429);
  }
  const user = await dataStore.getUser(challenge.userId);
  if (!user) throw httpError('This verification request is no longer available. Please start again.', 400);

  const code = createCode();
  await emailService.sendOtp(user.email, code, challenge.purpose);
  const now = new Date();
  return dataStore.updateOtp(challenge.id, {
    codeHash: await bcrypt.hash(code, 10),
    attempts: 0,
    expiresAt: new Date(now.getTime() + OTP_LIFETIME_MS),
    lastSentAt: now
  });
}

async function verifyOtp(challenge, code) {
  if (!challenge || new Date(challenge.expiresAt).getTime() <= Date.now()) {
    throw httpError('The verification code has expired. Request a new code.', 400);
  }
  if (challenge.attempts >= MAX_ATTEMPTS) {
    throw httpError('Too many incorrect attempts. Request a new code.', 429);
  }
  const validFormat = typeof code === 'string' && /^\d{6}$/.test(code);
  const matches = validFormat && await bcrypt.compare(code, challenge.codeHash);
  if (!matches) {
    const updated = await dataStore.incrementOtpAttempts(challenge.id, MAX_ATTEMPTS);
    if (!updated) throw httpError('Too many incorrect attempts. Request a new code.', 429);
    const blocked = updated.attempts >= MAX_ATTEMPTS;
    throw httpError(
      blocked ? 'Too many incorrect attempts. Request a new code.' : 'The verification code is incorrect.',
      blocked ? 429 : 400
    );
  }
  return challenge;
}

async function recordFailedAttempt(challenge) {
  const updated = await dataStore.incrementOtpAttempts(challenge.id, MAX_ATTEMPTS);
  const blocked = !updated || updated.attempts >= MAX_ATTEMPTS;
  throw httpError(
    blocked ? 'Too many incorrect attempts. Request a new code.' : 'The authenticator code is incorrect.',
    blocked ? 429 : 400
  );
}

async function consumeOtp(challenge) {
  const consumed = await dataStore.consumeOtp(challenge.id, challenge.attempts);
  if (!consumed) throw httpError('This verification code has already been used or expired.', 400);
}

module.exports = {
  createOtp,
  resendOtp,
  verifyOtp,
  recordFailedAttempt,
  consumeOtp
};
