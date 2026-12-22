const METHODS = [
  'healthCheck',
  'getUser',
  'findUserByEmail',
  'findUserByUsername',
  'createUser',
  'updateUser',
  'updateRegistrationProfile',
  'incrementSessionVersion',
  'setUserDisabled',
  'consumeBackupCode',
  'listUsers',
  'createOtp',
  'getOtp',
  'deleteOtp',
  'deleteOtps',
  'updateOtp',
  'incrementOtpAttempts',
  'consumeOtp',
  'getLatestOtp',
  'createActivity',
  'listActivity',
  'createFile',
  'listFiles',
  'getFile',
  'deleteFile',
  'uploadObject',
  'downloadObject',
  'deleteObject'
];

const dataStore = Object.fromEntries(METHODS.map((method) => [
  method,
  (...args) => require('./firestoreStore')[method](...args)
]));

module.exports = dataStore;
