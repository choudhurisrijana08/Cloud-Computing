const express = require('express');
const rateLimit = require('express-rate-limit');
const asyncHandler = require('../middleware/asyncHandler');
const requireAuth = require('../middleware/auth');
const controller = require('../controllers/authController');

const router = express.Router();
function authLimiter() {
  return rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 12,
    standardHeaders: true,
    legacyHeaders: false,
    message: { message: 'Too many authentication attempts. Please try again later.' }
  });
}

router.post('/firebase/register', authLimiter(), asyncHandler(controller.firebaseRegister));
router.post('/firebase/session', authLimiter(), asyncHandler(controller.firebaseSession));
router.post('/verify-login', authLimiter(), asyncHandler(controller.verifyLogin));
router.post('/verify-registration', authLimiter(), asyncHandler(controller.verifyRegistration));
router.post('/resend-otp', authLimiter(), asyncHandler(controller.resendOtp));
router.post('/change-password', requireAuth, authLimiter(), asyncHandler(controller.changePassword));
router.post('/logout', requireAuth, asyncHandler(controller.logout));

module.exports = router;
