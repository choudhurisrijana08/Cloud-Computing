const crypto = require('crypto');
const { FieldValue } = require('firebase-admin/firestore');
const { getFirestore, getStorageBucket } = require('../config/firebaseAdmin');

const USER_COLLECTION = 'users';
const OTP_COLLECTION = 'otpChallenges';

function normalizeValue(value) {
  if (value && typeof value.toDate === 'function') return value.toDate();
  if (Array.isArray(value)) return value.map(normalizeValue);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, normalizeValue(item)]));
  }
  return value;
}

function userFromSnapshot(snapshot) {
  if (!snapshot.exists) return null;
  return { ...normalizeValue(snapshot.data()), id: snapshot.id, uid: snapshot.id };
}

function duplicateError(field) {
  const error = new Error(`An account with that ${field} already exists.`);
  error.code = 11000;
  error.keyPattern = { [field]: 1 };
  return error;
}

function cleaned(data) {
  return Object.fromEntries(Object.entries(data).filter(([, value]) => value !== undefined));
}

function asDate(value) {
  if (value instanceof Date) return value;
  return value && typeof value.toDate === 'function' ? value.toDate() : new Date(value);
}

function emailIndexId(email) {
  return crypto.createHash('sha256').update(email).digest('hex');
}

async function getUser(uid) {
  return userFromSnapshot(await getFirestore().collection(USER_COLLECTION).doc(uid).get());
}

async function findUserByEmail(email) {
  const db = getFirestore();
  const index = await db.collection('userEmails').doc(emailIndexId(email)).get();
  if (!index.exists || typeof index.data().uid !== 'string') return null;
  const user = await getUser(index.data().uid);
  return user && user.email === email ? user : null;
}

async function findUserByUsername(username) {
  const db = getFirestore();
  const index = await db.collection('usernames').doc(username).get();
  if (!index.exists || typeof index.data().uid !== 'string') return null;
  const user = await getUser(index.data().uid);
  return user && user.username === username ? user : null;
}

async function createUser(profile) {
  const db = getFirestore();
  const userRef = db.collection(USER_COLLECTION).doc(profile.uid);
  const emailRef = db.collection('userEmails').doc(emailIndexId(profile.email));
  const usernameRef = db.collection('usernames').doc(profile.username);
  const now = new Date();
  const user = {
    fullName: profile.fullName,
    fullNameLower: profile.fullName.toLowerCase(),
    username: profile.username,
    email: profile.email,
    firebaseUid: profile.firebaseUid || profile.uid,
    role: 'user',
    isDisabled: false,
    emailVerified: profile.emailVerified === true,
    mfaEnabled: false,
    mfaSecret: null,
    mfaPendingSecret: null,
    backupCodeHashes: [],
    sessionVersion: 0,
    createdAt: now
  };

  await db.runTransaction(async (transaction) => {
    const [existingUser, existingEmail, existingUsername] = await Promise.all([
      transaction.get(userRef),
      transaction.get(emailRef),
      transaction.get(usernameRef)
    ]);
    const emailOwnerId = existingEmail.exists ? existingEmail.data().uid : null;
    const usernameOwnerId = existingUsername.exists ? existingUsername.data().uid : null;
    const [emailOwner, usernameOwner] = await Promise.all([
      typeof emailOwnerId === 'string'
        ? transaction.get(db.collection(USER_COLLECTION).doc(emailOwnerId))
        : null,
      typeof usernameOwnerId === 'string'
        ? transaction.get(db.collection(USER_COLLECTION).doc(usernameOwnerId))
        : null
    ]);

    if (existingUser.exists) throw duplicateError('email');
    const emailIndexIsValid = existingEmail.exists
      && emailOwner && emailOwner.exists && emailOwner.data().email === profile.email;
    const usernameIndexIsValid = existingUsername.exists
      && usernameOwner && usernameOwner.exists && usernameOwner.data().username === profile.username;
    if (emailIndexIsValid) throw duplicateError('email');
    if (usernameIndexIsValid) throw duplicateError('username');

    transaction.create(userRef, user);
    if (existingEmail.exists) transaction.set(emailRef, { uid: profile.uid });
    else transaction.create(emailRef, { uid: profile.uid });
    if (existingUsername.exists) transaction.set(usernameRef, { uid: profile.uid });
    else transaction.create(usernameRef, { uid: profile.uid });
  });
  return { ...user, id: profile.uid, uid: profile.uid };
}

async function updateUser(uid, updates) {
  const ref = getFirestore().collection(USER_COLLECTION).doc(uid);
  await ref.update(cleaned(updates));
  return userFromSnapshot(await ref.get());
}

async function updateRegistrationProfile(uid, { fullName, username }) {
  const db = getFirestore();
  const userRef = db.collection(USER_COLLECTION).doc(uid);
  const usernameRef = db.collection('usernames').doc(username);

  await db.runTransaction(async (transaction) => {
    const userSnapshot = await transaction.get(userRef);
    if (!userSnapshot.exists) throw new Error('The account profile no longer exists.');

    const previousUsername = userSnapshot.data().username;
    const usernameSnapshot = await transaction.get(usernameRef);
    const previousUsernameRef = previousUsername && previousUsername !== username
      ? db.collection('usernames').doc(previousUsername)
      : null;
    const previousUsernameSnapshot = previousUsernameRef
      ? await transaction.get(previousUsernameRef)
      : null;

    const usernameOwnerId = usernameSnapshot.exists ? usernameSnapshot.data().uid : null;
    if (typeof usernameOwnerId === 'string' && usernameOwnerId !== uid) {
      const usernameOwner = await transaction.get(db.collection(USER_COLLECTION).doc(usernameOwnerId));
      if (usernameOwner.exists && usernameOwner.data().username === username) {
        throw duplicateError('username');
      }
    }

    transaction.update(userRef, {
      fullName,
      fullNameLower: fullName.toLowerCase(),
      username
    });
    transaction.set(usernameRef, { uid });
    if (previousUsernameRef
      && previousUsernameSnapshot.exists
      && previousUsernameSnapshot.data().uid === uid) {
      transaction.delete(previousUsernameRef);
    }
  });

  return getUser(uid);
}

async function incrementSessionVersion(uid) {
  const ref = getFirestore().collection(USER_COLLECTION).doc(uid);
  await ref.update({ sessionVersion: FieldValue.increment(1) });
  return userFromSnapshot(await ref.get());
}

async function setUserDisabled(uid, isDisabled) {
  const db = getFirestore();
  const ref = db.collection(USER_COLLECTION).doc(uid);
  await db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    if (!snapshot.exists) return;
    const user = snapshot.data();
    const updates = { isDisabled };
    if (user.isDisabled !== isDisabled) updates.sessionVersion = FieldValue.increment(1);
    transaction.update(ref, updates);
  });
  return userFromSnapshot(await ref.get());
}

async function consumeBackupCode(uid, hash) {
  const db = getFirestore();
  const ref = db.collection(USER_COLLECTION).doc(uid);
  return db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    if (!snapshot.exists) return false;
    const hashes = snapshot.data().backupCodeHashes || [];
    const index = hashes.indexOf(hash);
    if (index === -1) return false;
    hashes.splice(index, 1);
    transaction.update(ref, { backupCodeHashes: hashes });
    return true;
  });
}

async function listUsers({ page, limit, search }) {
  const users = getFirestore().collection(USER_COLLECTION);
  const query = search.trim().toLowerCase();
  let matches;
  if (query) {
    const fields = ['fullNameLower', 'username', 'email'];
    const snapshots = await Promise.all(fields.map((field) => users
      .where(field, '>=', query)
      .where(field, '<=', `${query}\uf8ff`)
      .get()));
    const found = new Map();
    for (const snapshot of snapshots) {
      for (const doc of snapshot.docs) found.set(doc.id, userFromSnapshot(doc));
    }
    matches = Array.from(found.values())
      .sort((left, right) => asDate(right.createdAt) - asDate(left.createdAt));
  } else {
    const [snapshot, count] = await Promise.all([
      users.orderBy('createdAt', 'desc').offset((page - 1) * limit).limit(limit).get(),
      users.count().get()
    ]);
    return {
      users: snapshot.docs.map(userFromSnapshot),
      total: count.data().count
    };
  }
  return {
    users: matches.slice((page - 1) * limit, page * limit),
    total: matches.length
  };
}

async function createOtp(challenge) {
  const id = crypto.randomUUID();
  const value = { ...challenge, createdAt: new Date() };
  await getFirestore().collection(OTP_COLLECTION).doc(id).create(value);
  return { ...value, id, _id: id };
}

async function getOtp(id) {
  const snapshot = await getFirestore().collection(OTP_COLLECTION).doc(id).get();
  if (!snapshot.exists) return null;
  return { ...normalizeValue(snapshot.data()), id: snapshot.id, _id: snapshot.id };
}

async function deleteOtp(id) {
  await getFirestore().collection(OTP_COLLECTION).doc(id).delete();
}

async function deleteOtps(uid, purpose) {
  const collection = getFirestore().collection(OTP_COLLECTION);
  const snapshot = await collection.where('userId', '==', uid).get();
  const batch = getFirestore().batch();
  let count = 0;
  for (const doc of snapshot.docs) {
    if (doc.data().purpose === purpose) {
      batch.delete(doc.ref);
      count += 1;
    }
  }
  if (count) await batch.commit();
}

async function updateOtp(id, updates) {
  const ref = getFirestore().collection(OTP_COLLECTION).doc(id);
  await ref.update(cleaned(updates));
  return getOtp(id);
}

async function incrementOtpAttempts(id, maxAttempts) {
  const db = getFirestore();
  const ref = db.collection(OTP_COLLECTION).doc(id);
  return db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    if (!snapshot.exists) return null;
    const challenge = snapshot.data();
    if (challenge.attempts >= maxAttempts) return null;
    const updated = { ...challenge, attempts: challenge.attempts + 1 };
    transaction.update(ref, { attempts: updated.attempts });
    return { ...normalizeValue(updated), id, _id: id };
  });
}

async function consumeOtp(id, attempts) {
  const db = getFirestore();
  const ref = db.collection(OTP_COLLECTION).doc(id);
  return db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(ref);
    if (!snapshot.exists) return false;
    const challenge = snapshot.data();
    if (challenge.attempts !== attempts || asDate(challenge.expiresAt).getTime() <= Date.now()) return false;
    transaction.delete(ref);
    return true;
  });
}

async function getLatestOtp(uid, purpose) {
  const snapshot = await getFirestore().collection(OTP_COLLECTION).where('userId', '==', uid).get();
  const challenge = snapshot.docs
    .map((doc) => ({ ...normalizeValue(doc.data()), id: doc.id, _id: doc.id }))
    .filter((item) => item.purpose === purpose)
    .sort((left, right) => asDate(right.createdAt) - asDate(left.createdAt))[0];
  return challenge || null;
}

async function createActivity(uid, activity) {
  const ref = getFirestore().collection(USER_COLLECTION).doc(uid).collection('activityLogs').doc();
  const value = { ...activity, timestamp: new Date() };
  await ref.create(value);
  return { ...value, id: ref.id };
}

async function listActivity(uid, limit) {
  const snapshot = await getFirestore().collection(USER_COLLECTION).doc(uid)
    .collection('activityLogs').orderBy('timestamp', 'desc').limit(limit).get();
  return snapshot.docs.map((doc) => ({ ...normalizeValue(doc.data()), id: doc.id }));
}

async function createFile(uid, file) {
  const ref = getFirestore().collection(USER_COLLECTION).doc(uid).collection('files').doc();
  const value = { ...file, createdAt: new Date() };
  await ref.create(value);
  return { ...value, id: ref.id };
}

async function listFiles(uid) {
  const snapshot = await getFirestore().collection(USER_COLLECTION).doc(uid)
    .collection('files').orderBy('createdAt', 'desc').get();
  return snapshot.docs.map((doc) => ({ ...normalizeValue(doc.data()), id: doc.id }));
}

async function getFile(uid, id) {
  const snapshot = await getFirestore().collection(USER_COLLECTION).doc(uid).collection('files').doc(id).get();
  return snapshot.exists ? { ...normalizeValue(snapshot.data()), id: snapshot.id } : null;
}

async function deleteFile(uid, id) {
  await getFirestore().collection(USER_COLLECTION).doc(uid).collection('files').doc(id).delete();
}

async function uploadObject(uid, storageName, buffer, mimeType) {
  await getStorageBucket().file(`users/${uid}/${storageName}`).save(buffer, {
    resumable: false,
    metadata: { contentType: mimeType }
  });
}

async function downloadObject(uid, storageName) {
  const [buffer] = await getStorageBucket().file(`users/${uid}/${storageName}`).download();
  return buffer;
}

async function deleteObject(uid, storageName) {
  await getStorageBucket().file(`users/${uid}/${storageName}`).delete();
}

async function healthCheck() {
  await getFirestore().collection('_securecloudHealth').limit(1).get();
}

module.exports = {
  healthCheck,
  getUser,
  findUserByEmail,
  findUserByUsername,
  createUser,
  updateUser,
  updateRegistrationProfile,
  incrementSessionVersion,
  setUserDisabled,
  consumeBackupCode,
  listUsers,
  createOtp,
  getOtp,
  deleteOtp,
  deleteOtps,
  updateOtp,
  incrementOtpAttempts,
  consumeOtp,
  getLatestOtp,
  createActivity,
  listActivity,
  createFile,
  listFiles,
  getFile,
  deleteFile,
  uploadObject,
  downloadObject,
  deleteObject
};
