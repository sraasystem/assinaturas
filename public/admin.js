const createForm = document.querySelector('#create-form');
const createButton = document.querySelector('#create-button');
const createMessage = document.querySelector('#create-message');
const listMessage = document.querySelector('#list-message');
const requestsList = document.querySelector('#requests-list');
const createdLink = document.querySelector('#created-link');

function setMessage(element, value, kind = '') {
  element.textContent = value || '';
  element.className = `form-message${kind ? ` ${kind}` : ''}`;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) },
    cache: 'no-store',
    credentials: 'same-origin',
  });
  const payload = response.headers.get('content-type')?.includes('application/json') ? await response.json() : {};
  if (response.status === 401) {
    window.location.replace('/login');
    throw new Error('Sua sessão terminou. Redirecionando para o login…');
  }
  if (!response.ok) throw new Error(payload.error || `Falha ao acessar o servidor (${response.status}).`);
  return payload;
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function dateText(value) {
  return new Intl.DateTimeFormat('pt-BR', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(value));
}

function actionLink(label, href, className = 'button button-quiet') {
  const link = element('a', className, label);
  link.href = href;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  return link;
}

function copyButton(text, label = 'Copiar link') {
  const button = element('button', 'button button-quiet', label);
  button.type = 'button';
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = 'Link copiado';
      window.setTimeout(() => { button.textContent = label; }, 1800);
    } catch {
      window.prompt('Copie o link de assinatura:', text);
    }
  });
  return button;
}

function renderCreated(request) {
  createdLink.replaceChildren();
  createdLink.classList.remove('hidden');
  createdLink.append(element('h3', '', 'Link de assinatura criado'));
  createdLink.append(element('p', '', 'Envie este link ao signatário. O contrato salvo neste pedido é uma cópia fixa do PDF apresentado.'));

  const row = element('div', 'link-row');
  const input = document.createElement('input');
  input.readOnly = true;
  input.value = request.publicUrl;
  input.setAttribute('aria-label', 'Link público para assinatura');
  row.append(input, copyButton(request.publicUrl));
  createdLink.append(row);

  const actions = element('div', 'created-actions');
  actions.append(actionLink('Enviar pelo WhatsApp', request.whatsappUrl, 'button button-primary'));
  actions.append(actionLink('Visualizar contrato', `/api/admin/requests/${request.id}/original.pdf`));
  createdLink.append(actions);
}

function renderRequest(request) {
  const card = element('article', 'request-card');
  const main = element('div', 'request-main');
  main.append(element('span', 'request-title', request.title || 'Contrato'));
  main.append(element('span', 'request-sub', `${request.pageCount} páginas · criado em ${dateText(request.createdAt)}`));

  const status = element('span', `status-pill${request.status === 'signed' ? ' signed' : ''}`, request.status === 'signed' ? 'Assinado' : 'Aguardando assinatura');
  const signer = element('div', 'request-meta');
  signer.append(status);
  signer.append(element('span', 'request-sub', request.status === 'signed'
    ? `Assinado por ${request.signerName} · ${dateText(request.signedAt)}`
    : (request.expectedSignerName ? `Para: ${request.expectedSignerName}` : 'Signatário ainda não identificado')));

  const actions = element('div', 'request-actions');
  if (request.status === 'signed') {
    actions.append(actionLink('Visualizar assinado', `/api/admin/requests/${request.id}/signed.pdf`));
    actions.append(actionLink('Baixar PDF', `/api/admin/requests/${request.id}/signed.pdf?download=1`, 'button button-secondary'));
  } else {
    actions.append(copyButton(request.publicUrl));
    actions.append(actionLink('Enviar pelo WhatsApp', request.whatsappUrl, 'button button-primary'));
    actions.append(actionLink('Ver contrato', `/api/admin/requests/${request.id}/original.pdf`));
  }
  card.append(main, signer, actions);
  return card;
}

async function loadRequests() {
  setMessage(listMessage, 'Carregando pedidos…');
  requestsList.replaceChildren();
  try {
    const { requests } = await api('/api/admin/requests');
    setMessage(listMessage, requests.length ? `${requests.length} pedido${requests.length === 1 ? '' : 's'} de assinatura` : '');
    if (!requests.length) {
      requestsList.append(element('div', 'empty-state', 'Ainda não há pedidos. Cole o link de um contrato em PDF acima para começar.'));
      return;
    }
    for (const request of requests) requestsList.append(renderRequest(request));
  } catch (error) {
    setMessage(listMessage, error.message, 'error');
  }
}

createForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  createdLink.classList.add('hidden');
  setMessage(createMessage, 'Baixando e conferindo o PDF…');
  createButton.disabled = true;
  try {
    const body = Object.fromEntries(new FormData(createForm).entries());
    const { request } = await api('/api/admin/requests', { method: 'POST', body: JSON.stringify(body) });
    renderCreated(request);
    setMessage(createMessage, 'O link está pronto para compartilhar.', 'success');
    createForm.reset();
    await loadRequests();
    createdLink.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } catch (error) {
    setMessage(createMessage, error.message, 'error');
  } finally {
    createButton.disabled = false;
  }
});

document.querySelector('#refresh-button').addEventListener('click', loadRequests);
document.querySelector('#logout-button').addEventListener('click', async () => {
  try { await api('/api/admin/logout', { method: 'POST' }); }
  finally { window.location.replace('/login'); }
});
loadRequests();
