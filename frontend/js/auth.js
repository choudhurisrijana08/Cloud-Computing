(() => {
  const $ = (selector) => document.querySelector(selector);
  let activeChallengeId = null;
  let loginNeedsMfa = false;
  let registrationNeedsMfa = false;

  async function getFirebaseClient() {
    const firebase = window.SecureCloudFirebaseReady
      ? await window.SecureCloudFirebaseReady
      : null;
    if (!firebase) throw new Error('Firebase is unavailable. Check the backend configuration and reload.');
    return firebase;
  }

  function showMessage(element, message, isError = false) {
    element.textContent = message;
    element.classList.toggle('message-error', isError);
    element.classList.toggle('message-success', !isError && Boolean(message));
  }

  function showForm(formId) {
    ['login-form', 'login-otp-form', 'forgot-form'].forEach((id) => {
      const form = document.getElementById(id);
      if (form) form.classList.toggle('is-hidden', id !== formId);
    });
    const footer = $('#signup-footer');
    if (footer) footer.classList.toggle('is-hidden', formId !== 'login-form');
  }

  function showLoginVerification(result) {
    activeChallengeId = result.challengeId;
    loginNeedsMfa = result.mfaRequired;
    $('#mfa-code-field').classList.toggle('is-hidden', !loginNeedsMfa);
    showForm('login-otp-form');
    showMessage($('#login-otp-message'), 'A verification code has been sent to your email.');
  }

  // Block double submits: a second request would replace the first emailed code.
  async function whileBusy(button, task) {
    if (button.disabled) return;
    button.disabled = true;
    try {
      await task();
    } finally {
      button.disabled = false;
    }
  }

  document.querySelectorAll('[data-show]').forEach((button) => {
    button.addEventListener('click', () => showForm(button.dataset.show));
  });

  const loginForm = $('#login-form');
  if (loginForm) {
    if (new URLSearchParams(window.location.search).get('accountExists') === '1') {
      showMessage(
        $('#login-message'),
        'An account with this email already exists. Sign in instead, or use Forgot password.'
      );
    }

    loginForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await whileBusy(event.submitter || event.currentTarget.querySelector('[type="submit"]'), async () => {
        const message = $('#login-message');
        showMessage(message, '');
        const form = new FormData(loginForm);
        try {
          const firebase = await getFirebaseClient();
          const credential = await firebase.signIn(
            form.get('identifier').trim(),
            form.get('password'),
            $('#remember-me').checked
          );
          await firebase.reloadUser(credential.user);
          const idToken = await firebase.getIdToken(credential.user, true);
          const result = await SecureCloudApi.post('/auth/firebase/session', {
            idToken,
            rememberMe: $('#remember-me').checked,
            passwordResetCompleted: new URLSearchParams(window.location.search).get('passwordReset') === '1'
          });
          showLoginVerification(result);
        } catch (error) {
          const invalidCredentials = [
            'auth/invalid-credential',
            'auth/invalid-login-credentials',
            'auth/user-not-found',
            'auth/wrong-password'
          ].includes(error.code);
          showMessage(message, invalidCredentials ? 'The email or password is incorrect.' : error.message, true);
        }
      });
    });
  }

  const loginOtpForm = $('#login-otp-form');
  if (loginOtpForm) {
    loginOtpForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await whileBusy(event.submitter || event.currentTarget.querySelector('[type="submit"]'), async () => {
        const message = $('#login-otp-message');
        showMessage(message, '');
        try {
          await SecureCloudApi.post('/auth/verify-login', {
            challengeId: activeChallengeId,
            otp: $('#login-otp').value.trim(),
            mfaCode: loginNeedsMfa ? $('#mfa-code').value.trim() : undefined
          });
          const firebase = await getFirebaseClient();
          firebase.track('login');
          window.location.assign('dashboard.html');
        } catch (error) {
          showMessage(message, error.message, true);
        }
      });
    });

    $('#resend-login-code').addEventListener('click', async (event) => {
      await whileBusy(event.currentTarget, async () => {
        const message = $('#login-otp-message');
        try {
          const result = await SecureCloudApi.post('/auth/resend-otp', { challengeId: activeChallengeId });
          activeChallengeId = result.challengeId;
          showMessage(message, 'A new code has been sent to your email.');
        } catch (error) {
          showMessage(message, error.message, true);
        }
      });
    });
  }

  const registerForm = $('#register-form');
  if (registerForm) {
    registerForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await whileBusy(event.submitter || event.currentTarget.querySelector('[type="submit"]'), async () => {
        const message = $('#register-message');
        showMessage(message, '');
        const form = new FormData(registerForm);
        if (form.get('password') !== form.get('confirmPassword')) {
          showMessage(message, 'The passwords do not match.', true);
          return;
        }
        try {
          const firebase = await getFirebaseClient();
          let credential;
          try {
            credential = await firebase.createAccount(
              form.get('email').trim(),
              form.get('password')
            );
          } catch (error) {
            if (error.code !== 'auth/email-already-in-use') throw error;
            try {
              credential = await firebase.signIn(form.get('email').trim(), form.get('password'), false);
            } catch (signInError) {
              if (['auth/invalid-credential', 'auth/invalid-login-credentials'].includes(signInError.code)) {
                window.location.assign('login.html?accountExists=1');
                return;
              }
              throw signInError;
            }
          }
          const idToken = await firebase.getIdToken(credential.user, true);
          const result = await SecureCloudApi.post('/auth/firebase/register', {
            idToken,
            fullName: form.get('fullName'),
            username: form.get('username')
          });
          activeChallengeId = result.challengeId;
          registrationNeedsMfa = result.mfaRequired === true;
          $('#register-mfa-code-field').classList.toggle('is-hidden', !registrationNeedsMfa);
          firebase.track('sign_up');
          registerForm.classList.add('is-hidden');
          $('#register-otp-form').classList.remove('is-hidden');
          showMessage($('#register-otp-message'), 'A six-digit verification code was sent to your email.');
        } catch (error) {
          if (error.status === 409 && /email already exists/i.test(error.message)) {
            window.location.assign('login.html?accountExists=1');
            return;
          }
          showMessage(message, error.message, true);
        }
      });
    });
  }

  const registerOtpForm = $('#register-otp-form');
  if (registerOtpForm) {
    registerOtpForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await whileBusy(event.submitter || event.currentTarget.querySelector('[type="submit"]'), async () => {
        const message = $('#register-otp-message');
        showMessage(message, '');
        try {
          await SecureCloudApi.post('/auth/verify-registration', {
            challengeId: activeChallengeId,
            otp: $('#register-otp').value.trim(),
            mfaCode: registrationNeedsMfa ? $('#register-mfa-code').value.trim() : undefined
          });
          window.location.assign('dashboard.html');
        } catch (error) {
          showMessage(message, error.message, true);
        }
      });
    });

    $('#resend-register-code').addEventListener('click', async (event) => {
      await whileBusy(event.currentTarget, async () => {
        const message = $('#register-otp-message');
        try {
          const result = await SecureCloudApi.post('/auth/resend-otp', { challengeId: activeChallengeId });
          activeChallengeId = result.challengeId;
          showMessage(message, 'A new verification code has been sent to your email.');
        } catch (error) {
          showMessage(message, error.message, true);
        }
      });
    });
  }

  const forgotForm = $('#forgot-form');
  if (forgotForm) {
    forgotForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      await whileBusy(event.submitter || event.currentTarget.querySelector('[type="submit"]'), async () => {
        const message = $('#forgot-message');
        try {
          const firebase = await getFirebaseClient();
          await firebase.sendPasswordResetEmail($('#reset-email').value.trim());
          showMessage(message, 'If an account matches, Firebase has sent a password reset link.');
        } catch (error) {
          showMessage(message, error.message, true);
        }
      });
    });
  }
})();
