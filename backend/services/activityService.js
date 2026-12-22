const dataStore = require('./dataStore');

async function record(user, eventType, req) {
  const uid = user.uid || user.id;
  await dataStore.createActivity(uid, {
    eventType,
    ip: typeof req.ip === 'string' ? req.ip.slice(0, 64) : '',
    userAgent: typeof req.get('user-agent') === 'string' ? req.get('user-agent').slice(0, 512) : ''
  });
}

module.exports = { record };
