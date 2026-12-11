import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { createReadStream } from 'node:fs';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { request as httpsRequest } from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import Database from 'better-sqlite3';
import { PDFDocument, StandardFonts, rgb } from 'pdf-lib';

const here = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(here, 'public');
const dataDir = path.resolve(process.env.DATA_DIR || path.join(here, 'data'));
const originalDir = path.join(dataDir, 'original');
const signedDir = path.join(dataDir, 'signed');
const databasePath = path.join(dataDir, 'signatures.sqlite');
const port = Number(process.env.PORT || 3000);
const publicBaseUrl = requiredEnv('PUBLIC_BASE_URL').replace(/\/+$/, '');
const adminUsername = requiredEnv('ADMIN_USERNAME');
const adminPassword = requiredEnv('ADMIN_PASSWORD');
const tokenSecret = requiredEnv('TOKEN_SECRET');
const maxPdfBytes = 25 * 1024 * 1024;
const maxRequestBytes = 750 * 1024;
const adminSessionCookie = 'signature_admin_session';
const adminSessionLifetimeMs = 12 * 60 * 60 * 1000;
const loginAttemptWindowMs = 15 * 60 * 1000;
const loginAttemptLimit = 5;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
let storeQueue = Promise.resolve();
const loginAttempts = new Map();

if (adminPassword.length < 16) throw new Error('ADMIN_PASSWORD deve ter ao menos 16 caracteres.');
if (tokenSecret.length < 32) throw new Error('TOKEN_SECRET deve ter ao menos 32 caracteres.');

await mkdir(originalDir, { recursive: true, mode: 0o700 });
await mkdir(signedDir, { recursive: true, mode: 0o700 });
const database = new Database(databasePath);
database.pragma('journal_mode = WAL');
database.pragma('busy_timeout = 5000');
database.exec(`
  CREATE TABLE IF NOT EXISTS signature_requests (
    id TEXT PRIMARY KEY,
    position INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    record_json TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS signature_requests_position_idx
    ON signature_requests(position);
  CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS admin_sessions_expiry_idx
    ON admin_sessions(expires_at);
`);

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Variável ${name} obrigatória.`);
  return value;
}

function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

function sameSecret(left, right) {
  const a = createHash('sha256').update(String(left)).digest();
  const b = createHash('sha256').update(String(right)).digest();
  return timingSafeEqual(a, b);
}

function makeToken(id) {
  const signature = createHmac('sha256', tokenSecret).update(id).digest('base64url');
  return Buffer.from(`${id}.${signature}`).toString('base64url');
}

function idFromToken(token) {
  try {
    if (!/^[A-Za-z0-9_-]{50,180}$/.test(token)) return null;
    const decoded = Buffer.from(token, 'base64url').toString('utf8');
    const splitAt = decoded.lastIndexOf('.');
    if (splitAt < 0) return null;
    const id = decoded.slice(0, splitAt);
    const supplied = decoded.slice(splitAt + 1);
    if (!uuidPattern.test(id)) return null;
    const expected = createHmac('sha256', tokenSecret).update(id).digest('base64url');
    return sameSecret(supplied, expected) ? id : null;
  } catch {
    return null;
  }
}

function publicLink(id) {
  return `${publicBaseUrl}/assinar/${makeToken(id)}`;
}

function readRecords() {
  return database.prepare('SELECT record_json FROM signature_requests ORDER BY position ASC')
    .all()
    .map(({ record_json }) => JSON.parse(record_json));
}

async function mutateRecords(operation) {
  const previous = storeQueue;
  let release;
  storeQueue = new Promise((resolve) => { release = resolve; });
  await previous;
  try {
    const records = readRecords();
    const result = await operation(records);
    const saveRecords = database.transaction((items) => {
      database.prepare('DELETE FROM signature_requests').run();
      const insert = database.prepare(`
        INSERT INTO signature_requests (id, position, created_at, record_json)
        VALUES (@id, @position, @created_at, @record_json)
      `);
      items.forEach((record, position) => insert.run({
        id: record.id,
        position,
        created_at: record.createdAt,
        record_json: JSON.stringify(record),
      }));
    });
    saveRecords(records);
    return result;
  } finally {
    release();
  }
}

function sendJson(response, status, payload) {
  const body = JSON.stringify(payload);
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  response.end(body);
}

function cookieToken(request) {
  const cookies = String(request.headers.cookie || '').split(';');
  for (const cookie of cookies) {
    const separator = cookie.indexOf('=');
    if (separator < 0 || cookie.slice(0, separator).trim() !== adminSessionCookie) continue;
    const value = cookie.slice(separator + 1).trim();
    return /^[A-Za-z0-9_-]{40,60}$/.test(value) ? value : null;
  }
  return null;
}

function adminSession(request) {
  const token = cookieToken(request);
  if (!token) return null;
  const tokenHash = sha256(token);
  const session = database.prepare(
    'SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at > ?',
  ).get(tokenHash, Date.now());
  return session ? { token, tokenHash } : null;
}

function cookieNeedsSecure(request) {
  const forwardedProto = String(request.headers['x-forwarded-proto'] || '')
    .split(',')[0].trim().toLowerCase();
  return publicBaseUrl.startsWith('https://')
    || forwardedProto === 'https'
    || Boolean(request.socket.encrypted);
}

function writeSessionCookie(request, response, token, maxAgeSeconds) {
  const secure = cookieNeedsSecure(request) ? '; Secure' : '';
  response.setHeader(
    'Set-Cookie',
    `${adminSessionCookie}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`,
  );
}

function requireAdmin(request, response, redirectToLogin = false) {
  if (adminSession(request)) return true;
  if (redirectToLogin && request.method === 'GET') {
    response.writeHead(303, { Location: '/login', 'Cache-Control': 'no-store' });
    response.end();
  } else {
    sendJson(response, 401, { error: 'Sua sessão terminou. Entre novamente para continuar.' });
  }
  return false;
}

async function readJson(request, limit = maxRequestBytes) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > limit) throw Object.assign(new Error('Corpo da requisicao muito grande.'), { status: 413 });
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw Object.assign(new Error('JSON invalido.'), { status: 400 });
  }
}

function isPrivateAddress(address) {
  const family = isIP(address);
  if (family === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224
      || (a === 169 && b === 254)
      || (a === 172 && b >= 16 && b <= 31)
      || (a === 192 && b === 168)
      || (a === 100 && b >= 64 && b <= 127)
      || (a === 192 && b === 0 && c === 0)
      || (a === 192 && b === 0 && c === 2)
      || (a === 198 && (b === 18 || b === 19))
      || (a === 198 && b === 51 && c === 100)
      || (a === 203 && b === 0 && c === 113);
  }
  if (family === 6) {
    const ip = address.toLowerCase();
    if (ip === '::' || ip === '::1' || ip.startsWith('fc') || ip.startsWith('fd')
      || /^fe[89ab]/.test(ip) || ip.startsWith('ff')) return true;
    const mapped = ip.match(/::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateAddress(mapped[1]);
    const hexMapped = ip.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const high = Number.parseInt(hexMapped[1], 16);
      const low = Number.parseInt(hexMapped[2], 16);
      return isPrivateAddress(`${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`);
    }
    return false;
  }
  return true;
}

async function validatePublicUrl(value) {
  let url;
  try { url = new URL(value); } catch { throw new Error('Informe uma URL valida para o PDF.'); }
  if (url.protocol !== 'https:' || url.username || url.password) {
    throw new Error('O contrato precisa estar em uma URL HTTPS publica, sem credenciais embutidas.');
  }
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('A URL do contrato precisa apontar para um servidor publico.');
  }
  let addresses;
  try {
    addresses = isIP(hostname)
      ? [{ address: hostname, family: isIP(hostname) }]
      : await lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error('Nao foi possivel localizar o servidor do PDF.');
  }
  if (!addresses.length || addresses.some(({ address }) => isPrivateAddress(address))) {
    throw new Error('O endereço do contrato nao pode apontar para uma rede privada.');
  }
  return { url, addresses };
}

function requestExternalPdf(url, addresses) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      callback(value);
    };
    const hostname = url.hostname.replace(/^\[|\]$/g, '');
    const request = httpsRequest({
      protocol: 'https:',
      hostname,
      port: url.port || 443,
      path: `${url.pathname}${url.search}`,
      method: 'GET',
      servername: isIP(hostname) ? undefined : hostname,
      headers: { Accept: 'application/pdf,application/octet-stream;q=0.8', 'User-Agent': 'SignaturePrototype/0.1' },
      lookup: (_host, options, callback) => {
        if (options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
    }, (response) => {
      const status = response.statusCode || 0;
      const location = response.headers.location;
      if ([301, 302, 303, 307, 308].includes(status) && location) {
        response.resume();
        finish(resolve, { status, location, headers: response.headers });
        return;
      }
      if (status !== 200) {
        response.resume();
        finish(reject, new Error(`O servidor do contrato respondeu HTTP ${status}.`));
        return;
      }
      const contentLength = Number(response.headers['content-length'] || 0);
      if (contentLength > maxPdfBytes) {
        response.resume();
        finish(reject, new Error('O PDF ultrapassa o limite de 25 MB.'));
        return;
      }
      const chunks = [];
      let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxPdfBytes) {
          request.destroy(new Error('O PDF ultrapassa o limite de 25 MB.'));
          return;
        }
        chunks.push(chunk);
      });
      response.on('end', () => finish(resolve, {
        status,
        headers: response.headers,
        body: Buffer.concat(chunks),
      }));
      response.on('error', (error) => finish(reject, error));
    });
    request.setTimeout(20000, () => request.destroy(new Error('Tempo limite ao baixar o PDF.')));
    request.on('error', (error) => finish(reject, error));
    request.end();
  });
}

async function downloadPdf(source) {
  let current = source;
  for (let redirects = 0; redirects <= 4; redirects += 1) {
    const { url, addresses } = await validatePublicUrl(current);
    const result = await requestExternalPdf(url, addresses);
    if (result.location) {
      if (redirects === 4) throw new Error('O servidor do contrato redirecionou muitas vezes.');
      current = new URL(result.location, url).toString();
      continue;
    }
    const contentType = String(result.headers['content-type'] || '').toLowerCase();
    if (contentType && !contentType.includes('pdf') && !contentType.includes('octet-stream')) {
      throw new Error('O link precisa abrir diretamente um arquivo PDF, nao uma pagina HTML.');
    }
    if (result.body.subarray(0, 5).toString('ascii') !== '%PDF-') {
      throw new Error('O conteudo do link nao parece ser um arquivo PDF valido.');
    }
    return { bytes: result.body, finalUrl: url };
  }
  throw new Error('Nao foi possivel baixar o PDF.');
}

function normalizePhone(value) {
  const digits = String(value || '').replace(/\D/g, '');
  if (!digits) return '';
  if (digits.length < 10 || digits.length > 15) throw new Error('Informe o WhatsApp com DDD e codigo do pais.');
  return digits.length <= 11 ? `55${digits}` : digits;
}

function safeDisplayText(value, maxLength = 220) {
  return String(value || '').normalize('NFC').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maxLength);
}

function ipFromHeader(value, publicOnly = false) {
  const values = Array.isArray(value) ? value : [value];
  for (const item of values) {
    for (const part of String(item || '').split(',')) {
      const candidate = part.trim().replace(/^"|"$/g, '');
      if (isIP(candidate) && (!publicOnly || !isPrivateAddress(candidate))) return candidate;
    }
  }
  return null;
}

function clientIp(request) {
  const cloudflareAddress = ipFromHeader(request.headers['cf-connecting-ip']);
  if (cloudflareAddress) return cloudflareAddress;
  const trueClientAddress = ipFromHeader(request.headers['true-client-ip']);
  if (trueClientAddress) return trueClientAddress;
  for (const header of ['x-forwarded-for', 'x-real-ip']) {
    const address = ipFromHeader(request.headers[header], true);
    if (address) return address;
  }
  const remoteAddress = request.socket.remoteAddress;
  return isIP(remoteAddress || '') && !isPrivateAddress(remoteAddress) ? remoteAddress : 'indisponivel';
}

function publicRecord(record) {
  return {
    id: record.id,
    title: record.title,
    status: record.status,
    pageCount: record.pageCount,
    expectedSignerName: record.expectedSignerName,
    createdAt: record.createdAt,
    signedAt: record.signedAt || null,
  };
}

function adminRecord(record) {
  const link = publicLink(record.id);
  const message = `Ola${record.expectedSignerName ? `, ${record.expectedSignerName}` : ''}! Assine o contrato "${record.title}" neste link: ${link}`;
  const waNumber = record.whatsappPhone ? `/${record.whatsappPhone}` : '/';
  return {
    ...publicRecord(record),
    signerName: record.signerName || null,
    whatsappPhone: record.whatsappPhone || '',
    sourceHost: record.sourceHost,
    sourcePath: record.sourcePath,
    originalSha256: record.originalSha256,
    signedSha256: record.signedSha256 || null,
    publicUrl: link,
    whatsappUrl: `https://wa.me${waNumber}?text=${encodeURIComponent(message)}`,
  };
}

function drawWrapped(page, text, x, y, maxWidth, font, size, color, lineHeight) {
  const words = text.split(/\s+/);
  let line = '';
  let currentY = y;
  for (const word of words) {
    const candidate = line ? `${line} ${word}` : word;
    if (font.widthOfTextAtSize(candidate, size) > maxWidth && line) {
      page.drawText(line, { x, y: currentY, size, font, color });
      currentY -= lineHeight;
      line = word;
    } else line = candidate;
  }
  if (line) page.drawText(line, { x, y: currentY, size, font, color });
  return currentY - lineHeight;
}

async function appendSignatureReceipt(originalBytes, record, signatureBytes, signerName, signedAt, ip) {
  const pdf = await PDFDocument.load(originalBytes);
  const originalPageCount = pdf.getPageCount();
  if (!originalPageCount) throw new Error('O contrato nao contem paginas.');
  const lastPage = pdf.getPage(originalPageCount - 1);
  const { width, height } = lastPage.getSize();
  const page = pdf.addPage([width, height]);
  const regular = await pdf.embedFont(StandardFonts.Helvetica);
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold);
  const navy = rgb(0.08, 0.16, 0.28);
  const teal = rgb(0.02, 0.48, 0.47);
  const grey = rgb(0.29, 0.34, 0.4);
  const margin = 54;
  const maxWidth = width - margin * 2;
  const signature = await pdf.embedPng(signatureBytes);
  for (const originalPage of pdf.getPages().slice(0, originalPageCount)) {
    const { width: pageWidth, height: pageHeight } = originalPage.getSize();
    const pageMargin = Math.min(22, pageWidth * 0.05, pageHeight * 0.05);
    const maxSignatureWidth = Math.max(1, Math.min(72, pageWidth - pageMargin * 2));
    const maxSignatureHeight = Math.max(1, Math.min(18, pageHeight - pageMargin * 2));
    const signatureScale = Math.min(
      maxSignatureWidth / signature.width,
      maxSignatureHeight / signature.height,
    );
    const signatureWidth = signature.width * signatureScale;
    const signatureHeight = signature.height * signatureScale;
    originalPage.drawImage(signature, {
      x: pageWidth - pageMargin - signatureWidth,
      y: pageMargin,
      width: signatureWidth,
      height: signatureHeight,
    });
  }
  const localDate = new Intl.DateTimeFormat('pt-BR', {
    dateStyle: 'long', timeStyle: 'short', timeZone: 'America/Sao_Paulo',
  }).format(new Date(signedAt));

  page.drawText('COMPROVANTE DE ASSINATURA ELETRÔNICA', {
    x: margin, y: height - 66, size: 16, font: bold, color: navy,
  });
  page.drawText('Anexo ao contrato apresentado nas páginas anteriores', {
    x: margin, y: height - 88, size: 10, font: regular, color: grey,
  });
  page.drawLine({ start: { x: margin, y: height - 106 }, end: { x: width - margin, y: height - 106 }, thickness: 1.2, color: teal });

  let y = height - 142;
  const fields = [
    ['Documento', record.title],
    ['Signatário', signerName],
    ['Data e horário', `${localDate} (horário de Brasília)`],
    ['Endereço IP registrado', ip],
    ['Páginas do contrato original', String(originalPageCount)],
    ['Hash SHA-256 do contrato original', record.originalSha256],
  ];
  for (const [label, value] of fields) {
    page.drawText(`${label}:`, { x: margin, y, size: 9, font: bold, color: navy });
    y -= 14;
    y = drawWrapped(page, safeDisplayText(value, 400), margin, y, maxWidth, regular, 9, grey, 12);
    y -= 7;
  }

  y -= 2;
  page.drawText('Assinatura manuscrita capturada', { x: margin, y, size: 10, font: bold, color: navy });
  y -= 18;
  page.drawRectangle({ x: margin, y: y - 96, width: Math.min(340, maxWidth), height: 104, borderColor: rgb(0.82, 0.86, 0.89), borderWidth: 0.8, color: rgb(1, 1, 1) });
  const maxImageWidth = Math.min(310, maxWidth - 30);
  const scale = Math.min(maxImageWidth / signature.width, 78 / signature.height);
  const imageWidth = signature.width * scale;
  const imageHeight = signature.height * scale;
  page.drawImage(signature, { x: margin + 14, y: y - 84 + (78 - imageHeight) / 2, width: imageWidth, height: imageHeight });

  let noteY = y - 132;
  noteY = drawWrapped(
    page,
    'O signatário declara que teve oportunidade de ler o documento exibido e que confirmou eletronicamente sua concordância. O registro inclui a imagem manuscrita, a data e o endereço IP informados acima.',
    margin, noteY, maxWidth, regular, 9, grey, 14,
  );
  noteY -= 13;
  drawWrapped(
    page,
    'O conteúdo e a paginação do contrato são preservados. Esta rubrica visual aparece no canto inferior direito de cada página, seguida por este comprovante. O hash identifica o arquivo original usado na assinatura.',
    margin, noteY, maxWidth, regular, 8, grey, 12,
  );

  page.drawLine({ start: { x: margin, y: 40 }, end: { x: width - margin, y: 40 }, thickness: 0.6, color: rgb(0.82, 0.86, 0.89) });
  page.drawText(`Assinatura registrada em ${signedAt} | Pagina ${originalPageCount + 1} de ${originalPageCount + 1}`, {
    x: margin, y: 25, size: 7, font: regular, color: grey,
  });
  pdf.setTitle(`${safeDisplayText(record.title, 90)} - copia assinada`);
  pdf.setSubject('Copia do contrato com comprovante de assinatura');
  return Buffer.from(await pdf.save());
}

async function sendPdfFile(response, filepath, filename, download = false) {
  const stat = await import('node:fs/promises').then(({ stat: getStat }) => getStat(filepath));
  response.writeHead(200, {
    'Content-Type': 'application/pdf',
    'Content-Length': stat.size,
    'Content-Disposition': `${download ? 'attachment' : 'inline'}; filename="${filename}"`,
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "frame-ancestors 'self'",
  });
  createReadStream(filepath).pipe(response);
}

async function serveStatic(response, name, contentType) {
  const file = path.join(publicDir, name);
  const bytes = await readFile(file);
  response.writeHead(200, {
    'Content-Type': contentType,
    'Content-Length': bytes.length,
    'Cache-Control': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
    'Referrer-Policy': 'no-referrer',
  });
  response.end(bytes);
}

function requestIdForAdmin(pathname) {
  const match = pathname.match(/^\/api\/admin\/requests\/([0-9a-f-]{36})\/(original|signed)\.pdf$/i);
  return match ? { id: match[1], kind: match[2] } : null;
}

function requestTokenForPublic(pathname) {
  const match = pathname.match(/^\/api\/public\/([A-Za-z0-9_-]+)(?:\/(original|signed)\.pdf)?$/);
  return match ? { token: match[1], kind: match[2] || 'metadata' } : null;
}

function loginThrottle(ip) {
  const now = Date.now();
  for (const [key, attempt] of loginAttempts) {
    if (attempt.resetAt <= now) loginAttempts.delete(key);
  }
  const attempt = loginAttempts.get(ip);
  return attempt && attempt.resetAt > now ? attempt : null;
}

function noteFailedLogin(ip) {
  const current = loginThrottle(ip);
  const attempt = current || { count: 0, resetAt: Date.now() + loginAttemptWindowMs };
  attempt.count += 1;
  loginAttempts.set(ip, attempt);
  if (loginAttempts.size > 1000) loginAttempts.delete(loginAttempts.keys().next().value);
}

async function handleAdminAuth(request, response, url) {
  if (request.method === 'GET' && (url.pathname === '/login' || url.pathname === '/login/')) {
    if (adminSession(request)) {
      response.writeHead(303, { Location: '/admin', 'Cache-Control': 'no-store' });
      response.end();
    } else {
      await serveStatic(response, 'login.html', 'text/html; charset=utf-8');
    }
    return true;
  }
  if (request.method === 'GET' && url.pathname === '/login.js') {
    await serveStatic(response, 'login.js', 'text/javascript; charset=utf-8');
    return true;
  }
  if (request.method === 'POST' && url.pathname === '/api/admin/login') {
    const ip = clientIp(request);
    const existing = loginThrottle(ip);
    if (existing?.count >= loginAttemptLimit) {
      sendJson(response, 429, { error: 'Muitas tentativas. Aguarde alguns minutos e tente novamente.' });
      return true;
    }
    const body = await readJson(request, 8_000);
    const username = String(body.username || '');
    const password = String(body.password || '');
    if (username.length > 160 || password.length > 256
      || !sameSecret(username, adminUsername) || !sameSecret(password, adminPassword)) {
      noteFailedLogin(ip);
      sendJson(response, 401, { error: 'Usuário ou senha incorretos.' });
      return true;
    }

    loginAttempts.delete(ip);
    const now = Date.now();
    const token = randomBytes(32).toString('base64url');
    const tokenHash = sha256(token);
    const expiresAt = now + adminSessionLifetimeMs;
    database.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(now);
    database.prepare('INSERT INTO admin_sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)')
      .run(tokenHash, now, expiresAt);
    writeSessionCookie(request, response, token, Math.floor(adminSessionLifetimeMs / 1000));
    sendJson(response, 200, { authenticated: true });
    return true;
  }
  if (request.method === 'POST' && url.pathname === '/api/admin/logout') {
    const session = adminSession(request);
    if (session) database.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(session.tokenHash);
    writeSessionCookie(request, response, '', 0);
    sendJson(response, 200, { authenticated: false });
    return true;
  }
  return false;
}

async function handleAdmin(request, response, url) {
  const isAdminPage = request.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/admin/');
  if (!requireAdmin(request, response, isAdminPage)) return true;
  if (request.method === 'GET' && (url.pathname === '/admin' || url.pathname === '/admin/')) {
    await serveStatic(response, 'admin.html', 'text/html; charset=utf-8');
    return true;
  }
  if (request.method === 'GET' && url.pathname === '/admin.js') {
    await serveStatic(response, 'admin.js', 'text/javascript; charset=utf-8');
    return true;
  }
  if (request.method === 'GET' && url.pathname === '/api/admin/requests') {
    const records = readRecords();
    sendJson(response, 200, { requests: records.map(adminRecord) });
    return true;
  }
  if (request.method === 'POST' && url.pathname === '/api/admin/requests') {
    const body = await readJson(request, 30_000);
    const contractUrl = safeDisplayText(body.contractUrl, 2048);
    const contractTitle = safeDisplayText(body.contractTitle, 120);
    const expectedSignerName = safeDisplayText(body.signerName, 120);
    const whatsappPhone = normalizePhone(body.whatsappPhone);
    if (!contractUrl) throw Object.assign(new Error('Informe o link HTTPS do contrato em PDF.'), { status: 400 });
    if (!contractTitle) throw Object.assign(new Error('Informe o título ou número do contrato.'), { status: 400 });

    const { bytes, finalUrl } = await downloadPdf(contractUrl);
    const sourceHash = sha256(bytes);
    let pageCount;
    try { pageCount = (await PDFDocument.load(bytes)).getPageCount(); }
    catch { throw Object.assign(new Error('Nao foi possivel ler o PDF. Remova senha ou protecao antes de criar o link.'), { status: 422 }); }
    if (pageCount < 1) throw Object.assign(new Error('O contrato precisa ter ao menos uma pagina.'), { status: 422 });

    const id = randomUUID();
    const record = {
      id,
      title: contractTitle,
      status: 'pending',
      pageCount,
      expectedSignerName,
      whatsappPhone,
      sourceHost: finalUrl.hostname,
      sourcePath: finalUrl.pathname.slice(0, 240),
      originalSha256: sourceHash,
      createdAt: new Date().toISOString(),
      signedAt: null,
      signerName: null,
      signerIp: null,
      signedSha256: null,
    };
    await writeFile(path.join(originalDir, `${id}.pdf`), bytes, { mode: 0o600, flag: 'wx' });
    await mutateRecords((records) => { records.unshift(record); return record; });
    sendJson(response, 201, { request: adminRecord(record) });
    return true;
  }
  const pdfRoute = requestIdForAdmin(url.pathname);
  if (request.method === 'GET' && pdfRoute) {
    const records = readRecords();
    const record = records.find((item) => item.id === pdfRoute.id);
    if (!record) { sendJson(response, 404, { error: 'Solicitacao nao encontrada.' }); return true; }
    if (pdfRoute.kind === 'signed' && record.status !== 'signed') {
      sendJson(response, 404, { error: 'Este contrato ainda nao foi assinado.' });
      return true;
    }
    const file = path.join(pdfRoute.kind === 'signed' ? signedDir : originalDir, `${record.id}.pdf`);
    await sendPdfFile(response, file, `${pdfRoute.kind === 'signed' ? 'contrato-assinado' : 'contrato'}-${record.id}.pdf`, url.searchParams.get('download') === '1');
    return true;
  }
  return false;
}

async function handlePublic(request, response, url) {
  const route = requestTokenForPublic(url.pathname);
  if (!route) return false;
  const id = idFromToken(route.token);
  if (!id) { sendJson(response, 404, { error: 'Link de assinatura invalido ou expirado.' }); return true; }
  const records = await readRecords();
  const record = records.find((item) => item.id === id);
  if (!record) { sendJson(response, 404, { error: 'Link de assinatura invalido ou expirado.' }); return true; }

  if (request.method === 'GET' && route.kind === 'metadata') {
    sendJson(response, 200, { request: publicRecord(record) });
    return true;
  }
  if (request.method === 'GET' && route.kind === 'original') {
    await sendPdfFile(response, path.join(originalDir, `${id}.pdf`), `contrato-${id}.pdf`);
    return true;
  }
  if (request.method === 'GET' && route.kind === 'signed') {
    if (record.status !== 'signed') { sendJson(response, 404, { error: 'O documento ainda nao foi assinado.' }); return true; }
    await sendPdfFile(response, path.join(signedDir, `${id}.pdf`), `contrato-assinado-${id}.pdf`, url.searchParams.get('download') === '1');
    return true;
  }
  if (request.method === 'POST' && route.kind === 'metadata') {
    const body = await readJson(request);
    const signerName = safeDisplayText(body.signerName, 120);
    if (signerName.length < 3) throw Object.assign(new Error('Informe o nome completo de quem esta assinando.'), { status: 400 });
    if (body.consent !== true) throw Object.assign(new Error('Confirme a leitura e a concordancia com o documento.'), { status: 400 });
    const signatureMatch = String(body.signatureDataUrl || '').match(/^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/);
    if (!signatureMatch) throw Object.assign(new Error('Assinatura vazia ou em formato invalido.'), { status: 400 });
    const signatureBytes = Buffer.from(signatureMatch[1], 'base64');
    if (signatureBytes.length > 400_000 || signatureBytes.length < 100
      || signatureBytes.subarray(0, 8).toString('hex') !== '89504e470d0a1a0a') {
      throw Object.assign(new Error('A imagem da assinatura e invalida ou muito grande.'), { status: 400 });
    }

    const ip = clientIp(request);
    const signedAt = new Date().toISOString();
    const signedRecord = await mutateRecords(async (items) => {
      const current = items.find((item) => item.id === id);
      if (!current) throw Object.assign(new Error('Solicitacao nao encontrada.'), { status: 404 });
      if (current.status !== 'pending') throw Object.assign(new Error('Este contrato ja foi assinado.'), { status: 409 });
      const originalBytes = await readFile(path.join(originalDir, `${id}.pdf`));
      const signedBytes = await appendSignatureReceipt(originalBytes, current, signatureBytes, signerName, signedAt, ip);
      const temporary = path.join(signedDir, `${id}.${randomUUID()}.tmp`);
      const finalFile = path.join(signedDir, `${id}.pdf`);
      await writeFile(temporary, signedBytes, { mode: 0o600, flag: 'wx' });
      await rename(temporary, finalFile);
      current.status = 'signed';
      current.signerName = signerName;
      current.signerIp = ip;
      current.signedAt = signedAt;
      current.signedSha256 = sha256(signedBytes);
      return current;
    });
    sendJson(response, 201, {
      request: publicRecord(signedRecord),
      signedDocumentUrl: `/api/public/${route.token}/signed.pdf`,
      signedDocumentDownloadUrl: `/api/public/${route.token}/signed.pdf?download=1`,
    });
    return true;
  }
  return false;
}

async function handle(request, response) {
  const host = request.headers.host || 'localhost';
  const url = new URL(request.url || '/', `http://${host}`);
  if (request.method === 'GET' && url.pathname === '/healthz') {
    sendJson(response, 200, { ok: true });
    return;
  }
  if (request.method === 'GET' && url.pathname === '/') {
    response.writeHead(302, { Location: '/admin', 'Cache-Control': 'no-store' });
    response.end();
    return;
  }
  if (await handleAdminAuth(request, response, url)) return;
  if (url.pathname === '/styles.css' && request.method === 'GET') {
    await serveStatic(response, 'styles.css', 'text/css; charset=utf-8');
    return;
  }
  if (url.pathname === '/admin' || url.pathname === '/admin/' || url.pathname === '/admin.js' || url.pathname.startsWith('/api/admin/')) {
    if (await handleAdmin(request, response, url)) return;
  }
  if (request.method === 'GET' && /^\/assinar\/[A-Za-z0-9_-]+$/.test(url.pathname)) {
    await serveStatic(response, 'sign.html', 'text/html; charset=utf-8');
    return;
  }
  if (request.method === 'GET' && url.pathname === '/sign.js') {
    await serveStatic(response, 'sign.js', 'text/javascript; charset=utf-8');
    return;
  }
  if (url.pathname.startsWith('/api/public/')) {
    if (await handlePublic(request, response, url)) return;
  }
  sendJson(response, 404, { error: 'Pagina ou recurso nao encontrado.' });
}

createServer((request, response) => {
  handle(request, response).catch((error) => {
    const status = Number.isInteger(error.status) ? error.status : 500;
    if (status >= 500) {
      const details = error instanceof Error
        ? { name: error.name, code: error.code || null, message: error.message, stack: error.stack }
        : { value: String(error) };
      console.error('Falha ao processar requisicao.', JSON.stringify({
        method: request.method,
        path: new URL(request.url, 'http://localhost').pathname,
        ...details,
      }));
    }
    if (!response.headersSent) sendJson(response, status, { error: status >= 500 ? 'Nao foi possivel concluir a operacao.' : error.message });
    else response.destroy();
  });
}).listen(port, '0.0.0.0', () => {
  console.log(`Prototipo independente de assinatura ouvindo na porta ${port}.`);
});
