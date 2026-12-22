require('dotenv').config();

const path = require('path');
const express = require('express');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const dataStore = require('./services/dataStore');
const emailService = require('./services/emailService');
const { getAdminApp } = require('./config/firebaseAdmin');
const requireAuth = require('./middleware/auth');
const requireRole = require('./middleware/role');
const asyncHandler = require('./middleware/asyncHandler');

const app = express();
const frontendPath = path.join(__dirname, '..', 'frontend');
const proxySetting = process.env.TRUST_PROXY;
const trustProxy = proxySetting === 'true'
  ? 1
  : /^\d+$/.test(proxySetting || '')
    ? Number(proxySetting)
    : proxySetting && proxySetting !== 'false'
      ? proxySetting.split(',').map((value) => value.trim()).filter(Boolean)
      : false;
app.set('trust proxy', trustProxy);

function validateConfiguration() {
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
    throw new Error('JWT_SECRET must be set to a random value of at least 32 characters.');
  }
  if (!/^[a-f0-9]{64}$/i.test(process.env.MFA_ENCRYPTION_KEY || '')) {
    throw new Error('MFA_ENCRYPTION_KEY must be a 64-character hexadecimal key.');
  }
  const firebaseWebConfig = [
    'FIREBASE_API_KEY',
    'FIREBASE_AUTH_DOMAIN',
    'FIREBASE_PROJECT_ID',
    'FIREBASE_STORAGE_BUCKET',
    'FIREBASE_MESSAGING_SENDER_ID',
    'FIREBASE_APP_ID'
  ];
  if (firebaseWebConfig.some((key) => !process.env[key])) {
    throw new Error('All Firebase web configuration variables must be set.');
  }
  getAdminApp();
  if (process.env.NODE_ENV === 'production' && !process.env.EMAIL_USER) {
    throw new Error('EMAIL_USER must be configured in production.');
  }
}

app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", 'https://www.gstatic.com', 'https://www.googletagmanager.com'],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:', 'https://www.google-analytics.com'],
      connectSrc: [
        "'self'",
        'https://www.gstatic.com',
        'https://firebase.googleapis.com',
        'https://identitytoolkit.googleapis.com',
        'https://securetoken.googleapis.com',
        'https://firebaseinstallations.googleapis.com',
        'https://firebaseanalytics.googleapis.com',
        'https://www.googleapis.com',
        'https://www.google-analytics.com',
        'https://region1.google-analytics.com',
        'https://analytics.google.com'
      ],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      frameAncestors: ["'none'"],
      formAction: ["'self'"]
    }
  }
}));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());
app.use('/api', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 200,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Too many requests. Please try again later.' }
}));

app.get('/api/health', asyncHandler(async (_req, res) => {
  await dataStore.healthCheck();
  res.json({ status: 'ok', services: { firestore: 'ok' } });
}));

app.get('/api/config/firebase', (req, res) => {
  const config = {
    apiKey: process.env.FIREBASE_API_KEY,
    authDomain: process.env.FIREBASE_AUTH_DOMAIN,
    projectId: process.env.FIREBASE_PROJECT_ID,
    storageBucket: process.env.FIREBASE_STORAGE_BUCKET,
    messagingSenderId: process.env.FIREBASE_MESSAGING_SENDER_ID,
    appId: process.env.FIREBASE_APP_ID,
    measurementId: process.env.FIREBASE_MEASUREMENT_ID
  };
  if (Object.entries(config).some(([key, value]) => key !== 'measurementId' && !value)) {
    return res.status(503).json({ message: 'Firebase is not configured.' });
  }
  res.json(config);
});

app.use('/api/auth', require('./routes/auth'));
app.use('/api/user', require('./routes/user'));
app.use('/api/mfa', require('./routes/mfa'));
app.use('/api/files', require('./routes/files'));

app.get(['/admin.html', '/admin'], requireAuth, requireRole('admin'), (req, res) => {
  res.sendFile(path.join(frontendPath, 'admin.html'));
});
app.use(express.static(frontendPath, { extensions: ['html'] }));
app.get('/', (req, res) => res.sendFile(path.join(frontendPath, 'index.html')));

app.use((req, res) => {
  res.status(404).json({ message: 'The requested resource was not found.' });
});

app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  if (error.code === 11000) {
    const duplicateField = Object.keys(error.keyPattern || {})[0];
    const field = duplicateField === 'username' ? 'username' : 'email';
    return res.status(409).json({ message: `An account with that ${field} already exists.` });
  }
  const status = Number.isInteger(error.status) ? error.status : 500;
  if (status >= 500) console.error('SecureCloud request failed:', error.message);
  res.status(status).json({
    message: status >= 500 && status !== 503
      ? 'The server could not complete the request.'
      : error.message
  });
});

async function start() {
  validateConfiguration();
  await dataStore.healthCheck();
  // Report email problems at startup without stopping the server.
  emailService.verifyEmail()
    .then(() => console.log('Email (Gmail SMTP) is ready.'))
    .catch((error) => console.error('Email is NOT working:', error.code || '', error.message));
  const port = Number(process.env.PORT) || 3000;
  app.listen(port, () => console.log(`SecureCloud is running at http://localhost:${port}`));
}

if (require.main === module) {
  start().catch((error) => {
    console.error('SecureCloud could not start:', error.message);
    process.exitCode = 1;
  });
}

module.exports = app;