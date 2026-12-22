function requireRole(...roles) {
  return function roleGuard(req, res, next) {
    if (!req.authUser || !roles.includes(req.authUser.role)) {
      return res.status(403).json({ message: 'You do not have permission to access this resource.' });
    }
    next();
  };
}

module.exports = requireRole;