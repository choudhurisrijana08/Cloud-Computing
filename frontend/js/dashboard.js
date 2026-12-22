(() => {
  const $ = (selector) => document.querySelector(selector);
  let firebaseAccount = false;

  function showMessage(element, message, isError = false) {
    element.textContent = message;
    element.classList.toggle('message-error', isError);
    element.classList.toggle('message-success', !isError && Boolean(message));
  }

  function showMfaView(view) {
    ['mfa-disabled-view', 'mfa-setup-view', 'mfa-enabled-view'].forEach((id) => {
      document.getElementById(id).classList.toggle('is-hidden', id !== view);
    });
    if (view !== 'mfa-enabled-view') $('#backup-codes-view').classList.add('is-hidden');
  }

  async function loadProfile() {
    try {
      const result = await SecureCloudApi.get('/user/me');
      const user = result.user;
      firebaseAccount = user.authProvider === 'firebase';
      $('#edit-full-name').value = user.fullName;
      $('#welcome-name').textContent = user.fullName.split(/\s+/)[0];
      $('#profile-name').textContent = user.fullName;
      $('#profile-username').textContent = user.username;
      $('#profile-email').textContent = user.email;
      $('#profile-role').textContent = user.role;
      $('#admin-link').classList.toggle('is-hidden', user.role !== 'admin');
      $('#profile-initials').textContent = user.fullName
        .split(/\s+/).slice(0, 2).map((part) => part[0]).join('').toUpperCase();
      $('#email-status').textContent = user.emailVerified ? 'Verified' : 'Not verified';
      $('#email-security-status').textContent = user.emailVerified ? 'Verified' : 'Pending';
      $('#email-security-status').classList.toggle('status-warning', !user.emailVerified);
      $('#mfa-status').textContent = user.mfaEnabled ? 'Enabled' : 'Disabled';
      $('#mfa-status').classList.toggle('status-warning', !user.mfaEnabled);
      showMfaView(user.mfaEnabled ? 'mfa-enabled-view' : 'mfa-disabled-view');
      await loadActivity();
    } catch (error) {
      if (error.status === 401) {
        window.location.replace('login.html');
        return;
      }
      showMessage($('#dashboard-message'), error.message, true);
    }
  }

  async function loadActivity() {
    try {
      const { events } = await SecureCloudApi.get('/user/activity');
      const list = $('#activity-list');
      list.replaceChildren(...events.map((event) => {
        const item = document.createElement('li');
        const label = event.eventType.replace(/-/g, ' ');
        item.textContent = `${label} · ${new Date(event.timestamp).toLocaleString()}`;
        return item;
      }));
      if (!events.length) {
        const item = document.createElement('li');
        item.textContent = 'No recent activity.';
        list.append(item);
      }
    } catch (error) {
      showMessage($('#dashboard-message'), error.message, true);
    }
  }

  async function loadFiles() {
    try {
      const { files } = await SecureCloudApi.get('/files');
      const list = $('#file-list');
      list.replaceChildren(...files.map((file) => {
        const item = document.createElement('li');
        const name = document.createElement('span');
        name.textContent = `${file.originalName} · ${(file.size / 1024).toFixed(1)} KB `;
        const download = document.createElement('button');
        download.className = 'text-button';
        download.type = 'button';
        download.textContent = 'Download';
        download.addEventListener('click', () => downloadFile(file));
        const remove = document.createElement('button');
        remove.className = 'text-button';
        remove.type = 'button';
        remove.textContent = 'Delete';
        remove.addEventListener('click', () => deleteFile(file.id || file._id));
        item.append(name, download, document.createTextNode(' · '), remove);
        return item;
      }));
      if (!files.length) {
        const item = document.createElement('li');
        item.textContent = 'No files uploaded yet.';
        list.append(item);
      }
    } catch (error) {
      showMessage($('#files-message'), error.message, true);
    }
  }

  async function downloadFile(file) {
    try {
      const response = await fetch(`/api/files/${encodeURIComponent(file.id || file._id)}`, {
        credentials: 'same-origin'
      });
      if (!response.ok) {
        const result = await response.json().catch(() => ({}));
        throw new Error(result.message || 'The file could not be downloaded.');
      }
      const blobUrl = URL.createObjectURL(await response.blob());
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = file.originalName;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
    } catch (error) {
      showMessage($('#files-message'), error.message, true);
    }
  }

  async function deleteFile(id) {
    try {
      await SecureCloudApi.request(`/files/${encodeURIComponent(id)}`, { method: 'DELETE' });
      showMessage($('#files-message'), 'File deleted.');
      await loadFiles();
    } catch (error) {
      showMessage($('#files-message'), error.message, true);
    }
  }

  $('#file-upload-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    const file = $('#file-input').files[0];
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    try {
      await SecureCloudApi.request('/files', { method: 'POST', body: formData });
      $('#file-upload-form').reset();
      showMessage($('#files-message'), 'File uploaded.');
      await loadFiles();
    } catch (error) {
      showMessage($('#files-message'), error.message, true);
    }
  });

  $('#logout-button').addEventListener('click', async () => {
    try {
      await SecureCloudApi.post('/auth/logout', {});
      const firebase = window.SecureCloudFirebaseReady
        ? await window.SecureCloudFirebaseReady
        : null;
      if (firebase) await firebase.signOut();
      window.location.replace('login.html');
    } catch (error) {
      showMessage($('#dashboard-message'), error.message, true);
    }
  });

  $('#change-password-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const payload = { newPassword: $('#new-password').value };
      if (firebaseAccount) {
        const firebase = window.SecureCloudFirebaseReady
          ? await window.SecureCloudFirebaseReady
          : null;
        if (!firebase) throw new Error('Firebase is unavailable. Try again after reloading the page.');
        payload.firebaseIdToken = await firebase.changePassword(
          $('#current-password').value,
          payload.newPassword
        );
      } else {
        payload.currentPassword = $('#current-password').value;
      }
      await SecureCloudApi.post('/auth/change-password', payload);
      $('#change-password-form').reset();
      await loadActivity();
      showMessage($('#password-message'), 'Your password has been changed. This session remains active.');
    } catch (error) {
      showMessage($('#password-message'), error.message, true);
    }
  });

  $('#profile-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await SecureCloudApi.request('/user/me', {
        method: 'PATCH',
        body: JSON.stringify({ fullName: $('#edit-full-name').value })
      });
      await loadProfile();
      showMessage($('#profile-message'), 'Your profile has been updated.');
    } catch (error) {
      showMessage($('#profile-message'), error.message, true);
    }
  });

  $('#setup-mfa-button').addEventListener('click', async () => {
    try {
      const result = await SecureCloudApi.post('/mfa/setup', {});
      $('#mfa-qr').src = result.qrCode;
      $('#mfa-qr').classList.remove('is-hidden');
      $('#mfa-manual-secret').textContent = result.secret;
      showMfaView('mfa-setup-view');
      showMessage($('#mfa-message'), '');
    } catch (error) {
      showMessage($('#mfa-message'), error.message, true);
    }
  });

  $('#enable-mfa-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const result = await SecureCloudApi.post('/mfa/enable', { code: $('#enable-mfa-code').value.trim() });
      $('#enable-mfa-code').value = '';
      displayBackupCodes(result.backupCodes);
      await loadProfile();
      showMessage($('#mfa-message'), 'Authenticator MFA is now enabled.');
    } catch (error) {
      showMessage($('#mfa-message'), error.message, true);
    }
  });

  function displayBackupCodes(codes) {
    const list = $('#backup-codes-list');
    list.replaceChildren(...codes.map((code) => {
      const item = document.createElement('li');
      const value = document.createElement('code');
      value.textContent = code;
      item.append(value);
      return item;
    }));
    $('#backup-codes-view').classList.remove('is-hidden');
  }

  $('#regenerate-backup-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      const result = await SecureCloudApi.post('/mfa/backup-codes', {
        code: $('#backup-auth-code').value.trim()
      });
      $('#backup-auth-code').value = '';
      displayBackupCodes(result.backupCodes);
      showMessage($('#mfa-message'), 'New backup codes are ready. Previous codes are no longer valid.');
    } catch (error) {
      showMessage($('#mfa-message'), error.message, true);
    }
  });

  $('#disable-mfa-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    try {
      await SecureCloudApi.post('/mfa/disable', { code: $('#disable-mfa-code').value.trim() });
      $('#disable-mfa-code').value = '';
      await loadProfile();
      showMessage($('#mfa-message'), 'Authenticator MFA has been disabled.');
    } catch (error) {
      showMessage($('#mfa-message'), error.message, true);
    }
  });

  loadProfile();
  loadFiles();
})();
