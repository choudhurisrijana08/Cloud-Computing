const jwt = require('jsonwebtoken');
const dataStore = require('../services/dataStore');
const asyncHandler = require('./asyncHandler');

const requireAuth = asyncHandler(async (req, res, next) => {
  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
    const origin = req.get('origin');
    const referer = req.get('referer');
    let requestOrigin;
    try {
      requestOrigin = origin ? new URL(origin).origin : referer ? new URL(referer).origin : '';
    } catch {
      return res.status(403).json({ message: 'The request origin is not allowed.' });
    }
    const expectedOrigin = `${req.protocol}://${req.get('host')}`;
    if (!requestOrigin || requestOrigin !== expectedOrigin) {
      return res.status(403).json({ message: 'The request origin is not allowed.' });
    }
  }

  const token = req.cookies.securecloud_session;
  if (!token) return res.status(401).json({ message: 'Please sign in to continue.' });

  let claims;
  try {
    claims = jwt.verify(token, process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ message: 'Your session has expired. Please sign in again.' });
  }

  const user = await dataStore.getUser(claims.sub);
  if (!user || !user.emailVerified || user.isDisabled || claims.ver !== user.sessionVersion) {
    return res.status(401).json({ message: 'Your session is no longer valid. Please sign in again.' });
  }
  req.authUser = user;
  req.sessionClaims = claims;
  next();
});

module.exports = requireAuth;
