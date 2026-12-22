const nodemailer = require('nodemailer');

let transporter;

function emailDeliveryError(message, cause) {
  const error = new Error(message);
  error.status = 503;
  if (cause) error.cause = cause;
  return error;
}

function getTransporter() {
  if (!process.env.EMAIL_USER || !process.env.EMAIL_APP_PASSWORD) {
    throw emailDeliveryError('Email OTP is not configured. Set EMAIL_USER and EMAIL_APP_PASSWORD in the backend environment.');
  }
  if (!transporter) {
    transporter = nodemailer.createTransport({
      service: 'gmail',
      connectionTimeout: 15000,
      greetingTimeout: 15000,
      socketTimeout: 20000,
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_APP_PASSWORD.replace(/\s/g, '')
      }
    });
  }
  return transporter;
}

async function sendOtp(email, code, purpose) {
  const descriptions = {
    login: 'complete your SecureCloud sign-in',
    registration: 'verify your SecureCloud email address'
  };
  const action = descriptions[purpose];
  if (!action) throw new Error('Unsupported email verification purpose.');

  const mailer = getTransporter();
  try {
    await mailer.sendMail({
      from: `"SecureCloud" <${process.env.EMAIL_USER}>`,
      to: email,
      subject: 'Your SecureCloud verification code',
      text: `Use ${code} to ${action}. This code expires in five minutes. If you did not request it, you can ignore this email.`,
      html: `<div style="font-family:Arial,sans-serif;color:#17213a;max-width:520px;margin:auto;padding:28px"><h2 style="margin:0 0 12px;color:#101a35">SecureCloud verification</h2><p>Use this code to ${action}:</p><p style="font-size:30px;font-weight:bold;letter-spacing:8px;color:#4e5ee4">${code}</p><p>This code expires in five minutes. If you did not request it, you can ignore this email.</p></div>`
    });
  } catch (error) {
    console.error('Email send failed:', error.code, error.responseCode || '', error.message);
    throw emailDeliveryError('Gmail could not send the verification code. Check EMAIL_USER and the Gmail App Password.', error);
  }
}

async function sendPasswordChanged(email) {
  await getTransporter().sendMail({
    from: `"SecureCloud" <${process.env.EMAIL_USER}>`,
    to: email,
    subject: 'Your SecureCloud password was changed',
    text: 'Your SecureCloud password was changed. If you did not make this change, reset your password immediately.'
  });
}

async function verifyEmail() {
  await getTransporter().verify();
}

module.exports = { sendOtp, sendPasswordChanged, verifyEmail };
