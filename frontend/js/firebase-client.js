import { initializeApp } from 'https://www.gstatic.com/firebasejs/12.3.0/firebase-app.js';
import {
  getAnalytics,
  isSupported,
  logEvent
} from 'https://www.gstatic.com/firebasejs/12.3.0/firebase-analytics.js';
import {
  browserLocalPersistence,
  browserSessionPersistence,
  createUserWithEmailAndPassword,
  EmailAuthProvider,
  getAuth,
  reauthenticateWithCredential,
  reload,
  sendPasswordResetEmail,
  setPersistence,
  signInWithEmailAndPassword,
  signOut,
  updatePassword
} from 'https://www.gstatic.com/firebasejs/12.3.0/firebase-auth.js';

export async function initializeSecureCloudFirebase() {
  const response = await fetch('/api/config/firebase', { credentials: 'same-origin' });
  if (!response.ok) throw new Error('Firebase configuration is unavailable.');

  const config = await response.json();
  const app = initializeApp(config, 'securecloud');
  const auth = getAuth(app);
  let analytics = null;
  if (config.measurementId) {
    try {
      if (await isSupported()) analytics = getAnalytics(app);
    } catch {
      analytics = null;
    }
  }

  return {
    auth,
    createAccount(email, password) {
      return createUserWithEmailAndPassword(auth, email, password);
    },
    async signIn(email, password, rememberMe) {
      await setPersistence(auth, rememberMe ? browserLocalPersistence : browserSessionPersistence);
      return signInWithEmailAndPassword(auth, email, password);
    },
    sendPasswordResetEmail(email) {
      return sendPasswordResetEmail(auth, email, {
        url: `${window.location.origin}/login.html?passwordReset=1`,
        handleCodeInApp: false
      });
    },
    reloadUser(user) {
      return reload(user);
    },
    getIdToken(user, forceRefresh = false) {
      return user.getIdToken(forceRefresh);
    },
    async changePassword(currentPassword, newPassword) {
      const user = auth.currentUser;
      if (!user || !user.email) throw new Error('Sign in with Firebase again before changing your password.');
      const credential = EmailAuthProvider.credential(user.email, currentPassword);
      await reauthenticateWithCredential(user, credential);
      await updatePassword(user, newPassword);
      return user.getIdToken(true);
    },
    signOut() {
      return signOut(auth);
    },
    track(eventName) {
      if (!analytics) return;
      try {
        logEvent(analytics, eventName, { method: 'password' });
      } catch {
        // Analytics failures must not interrupt authentication.
      }
    }
  };
}
