const express = require('express');
const asyncHandler = require('../middleware/asyncHandler');
const requireAuth = require('../middleware/auth');
const requireRole = require('../middleware/role');
const dataStore = require('../services/dataStore');

const router = express.Router();
const UID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

function httpError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function publicAdminUser(user) {
  return {
    id: user.uid || user.id,
    fullName: user.fullName,
    username: user.username,
    email: user.email,
    role: user.role,
    isDisabled: user.isDisabled,
    emailVerified: user.emailVerified,
    mfaEnabled: user.mfaEnabled,
    createdAt: user.createdAt
  };
}

router.get('/me', requireAuth, (req, res) => {
  const user = req.authUser;
  res.json({
    user: {
      id: user.uid,
      fullName: user.fullName,
      username: user.username,
      email: user.email,
      role: user.role,
      emailVerified: user.emailVerified,
      mfaEnabled: user.mfaEnabled,
      authProvider: 'firebase',
      createdAt: user.createdAt
    }
  });
});

router.patch('/me', requireAuth, asyncHandler(async (req, res) => {
  const fullName = typeof (req.body || {}).fullName === 'string' ? req.body.fullName.trim() : '';
  if (!fullName || fullName.length > 80) {
    throw httpError('Full name must be between 1 and 80 characters.', 400);
  }
  await dataStore.updateUser(req.authUser.uid, {
    fullName,
    fullNameLower: fullName.toLowerCase()
  });
  res.json({ message: 'Your profile has been updated.', fullName });
}));

router.get('/activity', requireAuth, asyncHandler(async (req, res) => {
  const events = await dataStore.listActivity(req.authUser.uid, 10);
  res.json({ events });
}));

router.get('/admin/users', requireAuth, requireRole('admin'), asyncHandler(async (req, res) => {
  const page = req.query.page === undefined ? 1 : Number(req.query.page);
  const limit = req.query.limit === undefined ? 20 : Number(req.query.limit);
  const search = typeof req.query.search === 'string' ? req.query.search.trim().slice(0, 100) : '';
  if (!Number.isInteger(page) || !Number.isInteger(limit) || page < 1 || limit < 1 || limit > 100
    || (req.query.search !== undefined && typeof req.query.search !== 'string')) {
    throw httpError('Page must be positive and limit must be between 1 and 100.', 400);
  }
  const result = await dataStore.listUsers({ page, limit, search });
  res.json({
    users: result.users.map(publicAdminUser),
    page,
    limit,
    total: result.total,
    pages: Math.ceil(result.total / limit)
  });
}));

router.patch('/admin/users/:id/role', requireAuth, requireRole('admin'), asyncHandler(async (req, res) => {
  const { id } = req.params;
  const { role } = req.body || {};
  if (!UID_PATTERN.test(id) || !['user', 'admin'].includes(role)) {
    throw httpError('Provide a valid user ID and role.', 400);
  }
  if (id === req.authUser.uid && role !== 'admin') {
    throw httpError('You cannot demote your own account.', 400);
  }
  const user = await dataStore.getUser(id);
  if (!user) throw httpError('The requested user was not found.', 404);
  const updated = await dataStore.updateUser(id, { role });
  res.json({ message: 'User role updated.', user: publicAdminUser(updated) });
}));

router.patch('/admin/users/:id/status', requireAuth, requireRole('admin'), asyncHandler(async (req, res) => {
  const { id } = req.params;
  const { isDisabled } = req.body || {};
  if (!UID_PATTERN.test(id) || typeof isDisabled !== 'boolean') {
    throw httpError('Provide a valid user ID and disabled status.', 400);
  }
  if (id === req.authUser.uid && isDisabled) {
    throw httpError('You cannot disable your own account.', 400);
  }
  const user = await dataStore.getUser(id);
  if (!user) throw httpError('The requested user was not found.', 404);
  const updated = await dataStore.setUserDisabled(id, isDisabled);
  res.json({
    message: isDisabled ? 'User account disabled.' : 'User account enabled.',
    user: {
      id: updated.uid,
      username: updated.username,
      role: updated.role,
      isDisabled: updated.isDisabled
    }
  });
}));

module.exports = router;
