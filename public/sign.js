const token = location.pathname.split('/').filter(Boolean).at(-1) || '';
const titleElement = document.querySelector('#contract-title');
const summaryElement = document.querySelector('#contract-summary');
const statusElement = document.querySelector('#sign-status');
const workspace = document.querySelector('#sign-workspace');
const invalidPanel = document.querySelector('#invalid-panel');
const completionPanel = document.querySelector('#completion-panel');
const signatureForm = document.querySelector('#signature-form');
const signatureCanvas = document.querySelector('#signature-canvas');
const context = signatureCanvas.getContext('2d');
const signButton = document.querySelector('#sign-button');
const signatureMessage = document.querySelector('#signature-message');
let requestRecord = null;
let hasSignature = false;
let isDrawing = false;
let lastPoint = null;

function message(element, text, kind = '') {
  element.textContent = text || '';
  element.className = `form-message${kind ? ` ${kind}` : ''}`;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) },
    cache: 'no-store',
  });
  const data = response.headers.get('content-type')?.includes('application/json') ? await response.json() : {};
  if (!response.ok) throw new Error(data.error || 'Não foi possível acessar este contrato.');
  return data;
}

function fitCanvas() {
  const rect = signatureCanvas.getBoundingClientRect();
  if (!rect.width) return;
  const ratio = Math.max(1, window.devicePixelRatio || 1);
  const old = hasSignature ? signatureCanvas.toDataURL('image/png') : null;
  signatureCanvas.width = Math.round(rect.width * ratio);
  signatureCanvas.height = Math.round(rect.height * ratio);
  context.setTransform(ratio, 0, 0, ratio, 0, 0);
  context.lineWidth = 2.3;
  context.lineCap = 'round';
  context.lineJoin = 'round';
  context.strokeStyle = '#183a56';
  if (old) {
    const image = new Image();
    image.onload = () => context.drawImage(image, 0, 0, rect.width, rect.height);
    image.src = old;
  }
}

function pointerPosition(event) {
  const rect = signatureCanvas.getBoundingClientRect();
  return { x: event.clientX - rect.left, y: event.clientY - rect.top };
}

signatureCanvas.addEventListener('pointerdown', (event) => {
  event.preventDefault();
  signatureCanvas.setPointerCapture(event.pointerId);
  isDrawing = true;
  lastPoint = pointerPosition(event);
  context.beginPath();
  context.moveTo(lastPoint.x, lastPoint.y);
  context.lineTo(lastPoint.x + 0.01, lastPoint.y + 0.01);
  context.stroke();
  hasSignature = true;
});

signatureCanvas.addEventListener('pointermove', (event) => {
  if (!isDrawing || !lastPoint) return;
  event.preventDefault();
  const next = pointerPosition(event);
  context.beginPath();
  context.moveTo(lastPoint.x, lastPoint.y);
  context.lineTo(next.x, next.y);
  context.stroke();
  lastPoint = next;
  hasSignature = true;
});

function stopDrawing() { isDrawing = false; lastPoint = null; }
signatureCanvas.addEventListener('pointerup', stopDrawing);
signatureCanvas.addEventListener('pointercancel', stopDrawing);
signatureCanvas.addEventListener('lostpointercapture', stopDrawing);
window.addEventListener('resize', fitCanvas);

document.querySelector('#clear-signature').addEventListener('click', () => {
  context.clearRect(0, 0, signatureCanvas.width, signatureCanvas.height);
  hasSignature = false;
  message(signatureMessage, '');
});

function showInvalid(errorText) {
  workspace.classList.add('hidden');
  completionPanel.classList.add('hidden');
  invalidPanel.classList.remove('hidden');
  document.querySelector('#invalid-copy').textContent = errorText || 'Confira o link recebido ou solicite um novo link à pessoa que enviou o contrato.';
}

function showComplete(signerName, signedAt, signedUrl, downloadUrl) {
  workspace.classList.add('hidden');
  invalidPanel.classList.add('hidden');
  completionPanel.classList.remove('hidden');
  document.querySelector('#completion-title').textContent = requestRecord?.status === 'signed' ? 'Este contrato já foi assinado' : 'Contrato assinado';
  const when = signedAt ? new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long', timeStyle: 'short', timeZone: 'America/Sao_Paulo' }).format(new Date(signedAt)) : '';
  document.querySelector('#completion-copy').textContent = signerName ? `Assinatura registrada em nome de ${signerName}${when ? `, em ${when}` : ''}. Você pode visualizar ou baixar a cópia final.` : 'Você pode visualizar ou baixar a cópia final do contrato.';
  document.querySelector('#view-signed').href = signedUrl;
  document.querySelector('#download-signed').href = downloadUrl;
  message(statusElement, '');
}

async function loadRequest() {
  try {
    if (!token) throw new Error('Este link não contém um código de assinatura válido.');
    const { request } = await api(`/api/public/${encodeURIComponent(token)}`);
    requestRecord = request;
    titleElement.textContent = request.title || 'Contrato para assinatura';
    summaryElement.textContent = `Este pedido está vinculado a um PDF de ${request.pageCount} páginas. Confira todas as páginas antes de confirmar.`;
    const originalUrl = `/api/public/${encodeURIComponent(token)}/original.pdf`;
    const signedUrl = `/api/public/${encodeURIComponent(token)}/signed.pdf`;
    const downloadUrl = `${signedUrl}?download=1`;
    if (request.status === 'signed') {
      showComplete(null, request.signedAt, signedUrl, downloadUrl);
      document.querySelector('#completion-title').textContent = 'Este contrato já foi assinado';
      document.querySelector('#completion-copy').textContent = `A assinatura foi concluída${request.signedAt ? ` em ${new Intl.DateTimeFormat('pt-BR', { dateStyle: 'long', timeStyle: 'short', timeZone: 'America/Sao_Paulo' }).format(new Date(request.signedAt))}` : ''}. Esta via permite visualizar e baixar o PDF final.`;
      return;
    }
    document.querySelector('#contract-frame').src = `${originalUrl}#toolbar=1&navpanes=0&view=FitH`;
    document.querySelector('#open-original').href = originalUrl;
    const signerInput = document.querySelector('#signer-name');
    if (request.expectedSignerName) signerInput.value = request.expectedSignerName;
    workspace.classList.remove('hidden');
    window.requestAnimationFrame(fitCanvas);
  } catch (error) {
    showInvalid(error.message);
  }
}

signatureForm.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!hasSignature) { message(signatureMessage, 'Desenhe sua assinatura no quadro antes de continuar.', 'error'); return; }
  if (!signatureForm.reportValidity()) return;
  signButton.disabled = true;
  message(signatureMessage, 'Registrando a assinatura e preparando a cópia final…');
  try {
    const signerName = document.querySelector('#signer-name').value.trim();
    const { request, signedDocumentUrl, signedDocumentDownloadUrl } = await api(`/api/public/${encodeURIComponent(token)}`, {
      method: 'POST',
      body: JSON.stringify({ signerName, consent: document.querySelector('#consent').checked, signatureDataUrl: signatureCanvas.toDataURL('image/png') }),
    });
    requestRecord = request;
    showComplete(signerName, request.signedAt, signedDocumentUrl, signedDocumentDownloadUrl);
  } catch (error) {
    message(signatureMessage, error.message, 'error');
    signButton.disabled = false;
  }
});

loadRequest();
