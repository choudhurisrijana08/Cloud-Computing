// Usage: npm run test:email -- someone@example.com
require('dotenv').config();
const { verifyEmail, sendOtp } = require('./services/emailService');

(async () => {
  const to = process.argv[2] || process.env.EMAIL_USER;
  await verifyEmail();
  console.log('Gmail login OK.');
  await sendOtp(to, '123456', 'login');
  console.log(`Test email sent to ${to}. Check Inbox and Spam.`);
})().catch((error) => {
  const cause = error.cause || error;
  console.error('FAILED:', cause.code || '', cause.responseCode || '', cause.message);
  process.exitCode = 1;
});
