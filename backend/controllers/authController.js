const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const dataStore = require('../services/dataStore');
const otpService = require('../services/otpService');
const { decryptSecret } = require('../services/mfaCrypto');
const { authenticator } = require('otplib');
const activityService = require('../services/activityService');
const firebaseTokenService = require('../services/firebaseTokenService');
const emailService = require('../services/emailService');

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function httpError(message, status = 400) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function validPassword(password) {
  return typeof password === 'string'
    && password.length >= 8
    && Buffer.byteLength(password, 'utf8') <= 72;
}

function recentlyAuthenticated(claims) {
  const now = Math.floor(Date.now() / 1000);
  return Number.isInteger(claims.auth_time)
    && claims.auth_time <= now
    && now - claims.auth_time <= 300;
}

async function verifyMfa(user, mfaCode, challenge, req) {
  if (!user.mfaEnabled) return;
  let validCode = typeof mfaCode === 'string'
    && /^\d{6}$/.test(mfaCode)
    && authenticator.check(mfaCode, decryptSecret(user.mfaSecret));
  if (!validCode && typeof mfaCode === 'string' && mfaCode.length <= 64) {
    for (const hash of user.backupCodeHashes || []) {
      if (await bcrypt.compare(mfaCode.trim(), hash)) {
        validCode = await dataStore.consumeBackupCode(user.uid, hash);
        if (validCode) break;
      }
    }
  }
  if (!validCode) {
    await activityService.record(user, 'login-failure', req);
    await otpService.recordFailedAttempt(challenge);
  }
}

function setSessionCookie(res, user, rememberMe) {
  const expiresIn = rememberMe ? '30d' : '8h';
  const token = jwt.sign(
    { sub: user.uid || user.id, ver: user.sessionVersion, rememberMe },
    process.env.JWT_SECRET,
    { expiresIn }
  );
  const options = {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  };
  if (rememberMe) options.maxAge = 30 * 24 * 60 * 60 * 1000;
  res.cookie('securecloud_session', token, options);
}

async function firebaseRegister(req, res) {
  const { fullName, username, idToken } = req.body || {};
  const claims = await firebaseTokenService.verifyIdToken(idToken, { requireEmailVerified: false });
  const email = normalizeEmail(claims.email);
  const cleanName = typeof fullName === 'string' ? fullName.trim() : '';
  const cleanUsername = typeof username === 'string' ? username.trim().toLowerCase() : '';
  if (!cleanName || cleanName.length > 80) throw httpError('Enter a name of 1 to 80 characters.');
  if (!/^[a-z0-9_]{3,24}$/.test(cleanUsername)) {
    throw httpError('Username must be 3 to 24 letters, numbers or underscores.');
  }
  if (!EMAIL_PATTERN.test(email) || email.length > 254) throw httpError('Enter a valid email address.');

  const existing = await dataStore.getUser(claims.sub);
  if (existing) {
    if (existing.email !== email) throw httpError('This Firebase account cannot be linked.', 409);
    const registrationUser = await dataStore.updateRegistrationProfile(existing.uid, {
      fullName: cleanName,
      username: cleanUsername
    });
    const challenge = await otpService.createOtp(registrationUser, 'registration');
    return res.json({
      message: 'A verification code has been sent to your email.',
      challengeId: challenge.id,
      mfaRequired: registrationUser.mfaEnabled
    });
  }
  const emailOwner = await dataStore.findUserByEmail(email);
  if (emailOwner) {
    if (emailOwner.isDisabled) throw httpError('This account is not eligible to register.', 403);
    const registrationUser = await dataStore.updateRegistrationProfile(emailOwner.uid, {
      fullName: cleanName,
      username: cleanUsername
    });
    const challenge = await otpService.createOtp(registrationUser, 'registration', false, claims.sub);
    return res.json({
      message: 'A verification code has been sent to your email.',
      challengeId: challenge.id,
      mfaRequired: registrationUser.mfaEnabled
    });
  }
  const user = await dataStore.createUser({
    uid: claims.sub,
    firebaseUid: claims.sub,
    fullName: cleanName,
    username: cleanUsername,
    email,
    emailVerified: false
  });
  const challenge = await otpService.createOtp(user, 'registration');
  res.status(201).json({
    message: 'A verification code has been sent to your email.',
    challengeId: challenge.id,
    mfaRequired: false
  });
}

async function firebaseSession(req, res) {
  const { idToken, rememberMe, passwordResetCompleted } = req.body || {};
  const claims = await firebaseTokenService.verifyIdToken(idToken, { requireEmailVerified: false });
  if (!recentlyAuthenticated(claims)) throw httpError('Please sign in again to continue.', 401);
  const email = normalizeEmail(claims.email);
  if (!EMAIL_PATTERN.test(email) || email.length > 254) {
    throw httpError('Firebase sign-in could not be verified.', 401);
  }

  let user = await dataStore.getUser(claims.sub);
  if (user && user.firebaseUid && user.firebaseUid !== claims.sub) {
    throw httpError('Firebase sign-in could not be verified.', 401);
  }
  if (!user) {
    user = await dataStore.findUserByEmail(email);
    if (!user || user.firebaseUid !== claims.sub) {
      throw httpError('Firebase sign-in could not be verified.', 401);
    }
  }
  if (user.email !== email) throw httpError('Firebase sign-in could not be verified.', 401);
  if (user.isDisabled) {
    await activityService.record(user, 'login-failure', req);
    throw httpError('Firebase sign-in could not be verified.', 401);
  }

  const updates = {};
  if (claims.email_verified === true && !user.emailVerified) updates.emailVerified = true;
  if (!user.emailVerified && claims.email_verified !== true) {
    throw httpError('Your email is not verified. Open Create account and register again with the same email and password to get a new code.', 403);
  }
  if (passwordResetCompleted === true) updates.sessionVersion = user.sessionVersion + 1;
  if (Object.keys(updates).length) user = await dataStore.updateUser(user.uid, updates);
  if (passwordResetCompleted === true) await activityService.record(user, 'password-reset', req);

  const challenge = await otpService.createOtp(user, 'login', rememberMe === true);
  res.json({
    message: 'A sign-in verification code has been sent to your email.',
    challengeId: challenge.id,
    emailVerificationRequired: false,
    mfaRequired: user.mfaEnabled
  });
}

async function verifyLogin(req, res) {
  const { challengeId, otp, mfaCode } = req.body || {};
  if (typeof challengeId !== 'string' || !UUID_PATTERN.test(challengeId)) {
    throw httpError('The verification request is invalid.');
  }
  const challenge = await dataStore.getOtp(challengeId);
  if (!challenge || challenge.purpose !== 'login') {
    throw httpError('This verification request is no longer available. Please sign in again.', 400);
  }
  try {
    await otpService.verifyOtp(challenge, otp);
  } catch (error) {
    if (challenge) {
      const failedUser = await dataStore.getUser(challenge.userId);
      if (failedUser) await activityService.record(failedUser, 'login-failure', req);
    }
    throw error;
  }

  const user = await dataStore.getUser(challenge.userId);
  if (!user || !user.emailVerified || user.isDisabled) {
    throw httpError('This account is not eligible to sign in.', 401);
  }
  await verifyMfa(user, mfaCode, challenge, req);

  await otpService.consumeOtp(challenge);
  setSessionCookie(res, user, challenge.rememberMe);
  await activityService.record(user, 'login-success', req);
  res.json({ message: 'You are signed in.' });
}

async function verifyRegistration(req, res) {
  const { challengeId, otp, mfaCode } = req.body || {};
  if (typeof challengeId !== 'string' || !UUID_PATTERN.test(challengeId)) {
    throw httpError('The verification request is invalid.');
  }
  const challenge = await dataStore.getOtp(challengeId);
  if (!challenge || challenge.purpose !== 'registration') {
    throw httpError('This verification request is no longer available. Please register again.', 400);
  }
  await otpService.verifyOtp(challenge, otp);

  const user = await dataStore.getUser(challenge.userId);
  if (!user || user.isDisabled) {
    throw httpError('This account is not eligible to sign in.', 401);
  }
  await verifyMfa(user, mfaCode, challenge, req);
  const updates = { emailVerified: true };
  if (challenge.firebaseUid && challenge.firebaseUid !== user.uid) {
    updates.firebaseUid = challenge.firebaseUid;
    updates.sessionVersion = user.sessionVersion + 1;
  }
  const verifiedUser = await dataStore.updateUser(user.uid, updates);
  await otpService.consumeOtp(challenge);
  setSessionCookie(res, verifiedUser, false);
  await activityService.record(verifiedUser, 'login-success', req);
  res.json({ message: 'Your email is verified and you are signed in.' });
}

async function resendOtp(req, res) {
  const { challengeId } = req.body || {};
  if (typeof challengeId !== 'string' || !UUID_PATTERN.test(challengeId)) {
    throw httpError('The verification request is invalid.');
  }
  const challenge = await otpService.resendOtp(challengeId);
  res.json({ message: 'A new verification code has been sent.', challengeId: challenge.id });
}

async function changePassword(req, res) {
  const { newPassword, firebaseIdToken } = req.body || {};
  if (!validPassword(newPassword)) {
    throw httpError('Password must be at least 8 characters and no more than 72 bytes.');
  }
  const claims = await firebaseTokenService.verifyIdToken(firebaseIdToken, { requireEmailVerified: false });
  const linkedFirebaseUid = req.authUser.firebaseUid || req.authUser.uid;
  if (claims.sub !== linkedFirebaseUid || !recentlyAuthenticated(claims)) {
    throw httpError('Re-authenticate with Firebase before changing your password.', 401);
  }

  const user = await dataStore.incrementSessionVersion(req.authUser.uid);
  if (!user) throw httpError('Your account could not be found.', 404);
  await activityService.record(user, 'password-change', req);
  setSessionCookie(res, user, req.sessionClaims.rememberMe === true);
  try {
    await emailService.sendPasswordChanged(user.email);
  } catch (error) {
    // The password is already changed, so a failed notice must not fail the request.
    console.error('Password change notice could not be sent:', error.message);
  }
  res.json({ message: 'Your password has been changed.' });
}

async function logout(req, res) {
  await dataStore.incrementSessionVersion(req.authUser.uid);
  res.clearCookie('securecloud_session', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/'
  });
  res.json({ message: 'You have been signed out.' });
}

module.exports = {
  firebaseRegister,
  firebaseSession,
  verifyLogin,
  verifyRegistration,
  resendOtp,
  changePassword,
  logout,
  validPassword
};
