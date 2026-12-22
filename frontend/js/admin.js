(() => {
  const $ = (selector) => document.querySelector(selector);
  let page = 1;
  let pages = 1;

  function showMessage(message, isError = false) {
    const element = $('#admin-message');
    element.textContent = message;
    element.classList.toggle('message-error', isError);
    element.classList.toggle('message-success', !isError && Boolean(message));
  }

  async function loadUsers() {
    try {
      const current = await SecureCloudApi.get('/user/me');
      if (current.user.role !== 'admin') {
        window.location.replace('dashboard.html');
        return;
      }
      const query = new URLSearchParams({
        page: String(page),
        limit: '20',
        search: $('#user-search').value.trim()
      });
      const result = await SecureCloudApi.get(`/user/admin/users?${query}`);
      pages = Math.max(1, result.pages);
      $('#pagination-label').textContent = `Page ${result.page} of ${pages} · ${result.total} users`;
      $('#previous-page').disabled = page <= 1;
      $('#next-page').disabled = page >= pages;
      const container = $('#user-list');
      container.replaceChildren(...result.users.map((user) => {
        const card = document.createElement('article');
        card.className = 'security-row';
        const details = document.createElement('div');
        const title = document.createElement('strong');
        title.textContent = `${user.fullName} (@${user.username})`;
        const email = document.createElement('span');
        email.textContent = `${user.email} · ${user.role}${user.isDisabled ? ' · disabled' : ''}`;
        details.append(title, email);
        card.append(details);
        if (user.id !== current.user.id) {
          const role = document.createElement('button');
          role.className = 'button button-outline button-small';
          role.type = 'button';
          role.textContent = user.role === 'admin' ? 'Make user' : 'Make admin';
          role.addEventListener('click', () => updateRole(user, user.role === 'admin' ? 'user' : 'admin'));
          const status = document.createElement('button');
          status.className = 'button button-outline button-small';
          status.type = 'button';
          status.textContent = user.isDisabled ? 'Enable' : 'Disable';
          status.addEventListener('click', () => updateStatus(user, !user.isDisabled));
          card.append(role, status);
        }
        return card;
      }));
    } catch (error) {
      if (error.status === 401) {
        window.location.replace('login.html');
        return;
      }
      if (error.status === 403) {
        window.location.replace('dashboard.html');
        return;
      }
      showMessage(error.message, true);
    }
  }

  async function updateRole(user, role) {
    try {
      await SecureCloudApi.request(`/user/admin/users/${encodeURIComponent(user._id || user.id)}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role })
      });
      showMessage('User role updated.');
      await loadUsers();
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  async function updateStatus(user, isDisabled) {
    try {
      await SecureCloudApi.request(`/user/admin/users/${encodeURIComponent(user._id || user.id)}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ isDisabled })
      });
      showMessage(isDisabled ? 'User account disabled.' : 'User account enabled.');
      await loadUsers();
    } catch (error) {
      showMessage(error.message, true);
    }
  }

  $('#search-form').addEventListener('submit', (event) => {
    event.preventDefault();
    page = 1;
    loadUsers();
  });
  $('#previous-page').addEventListener('click', () => {
    if (page > 1) page -= 1;
    loadUsers();
  });
  $('#next-page').addEventListener('click', () => {
    if (page < pages) page += 1;
    loadUsers();
  });
  loadUsers();
})();
