const form = document.querySelector('#login-form');
const usernameInput = document.querySelector('#username');
const passwordInput = document.querySelector('#password');
const button = document.querySelector('#login-button');
const message = document.querySelector('#login-message');
const togglePassword = document.querySelector('#toggle-password');

function setMessage(text, kind = '') {
  message.textContent = text;
  message.className = `login-message${kind ? ` ${kind}` : ''}`;
}

togglePassword.addEventListener('click', () => {
  const showing = passwordInput.type === 'text';
  passwordInput.type = showing ? 'password' : 'text';
  togglePassword.textContent = showing ? 'Mostrar' : 'Ocultar';
  togglePassword.setAttribute('aria-label', showing ? 'Mostrar senha' : 'Ocultar senha');
  togglePassword.setAttribute('aria-pressed', String(!showing));
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!form.reportValidity()) return;
  button.disabled = true;
  setMessage('Validando seu acesso…');

  try {
    const response = await fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: usernameInput.value, password: passwordInput.value }),
      cache: 'no-store',
      credentials: 'same-origin',
    });
    const payload = response.headers.get('content-type')?.includes('application/json')
      ? await response.json()
      : {};
    if (!response.ok) throw new Error(payload.error || 'Não foi possível entrar. Tente novamente.');
    window.location.replace('/admin');
  } catch (error) {
    setMessage(error.message || 'Não foi possível conectar ao servidor.', 'error');
    passwordInput.value = '';
    passwordInput.focus();
    button.disabled = false;
  }
});
