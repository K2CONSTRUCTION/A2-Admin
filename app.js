'use strict';
// Key Generator សម្រាប់ទូរស័ព្ទ។ ទម្រង់ Key ត្រូវដូច license_key.py ជានិច្ច។
// ឯកសារនេះជាសាធារណៈ៖ គ្មានសម្ងាត់ទេ។ Private Key ចូលមកតាមកូដភ្ជាប់ពី phone_key.py ដែលបានអ៊ិនគ្រីប។
const PUBLIC_KEY = '9d6e036edacb0ad9526aaeae55c69fdce92c47a777d4259d42c50673565a13ae';
const ITERATIONS = 1000000; // ត្រូវដូច phone_key.py
const OLD_KEY_LAST_DAY = '26-03-2027'; // ត្រូវដូច LEGACY_END ក្នុង license_key.py (ថ្ងៃមុនវា)
const LOCK_AFTER = 5 * 60 * 1000;

const $ = id => document.getElementById(id);
const bytes = text => new TextEncoder().encode(text);
let signer = null;
let hiddenAt = 0;

// ─── ទិន្នន័យក្នុងទូរស័ព្ទ ───

const standalone = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;

function parseLink(text) {
  const match = /(?:^|#k=)(1\.[A-Za-z0-9_-]{102})$/.exec(text.replace(/\s+/g, ''));
  return match ? match[1] : '';
}

function savedLink() {
  const stored = localStorage.getItem('link') || '';
  let fromUrl = parseLink(location.hash);
  // រូបតំណាងលើអេក្រង់រក្សា URL ចាស់ ដូច្នេះកូដដែលបានដកចេញមិនត្រូវត្រឡប់មកវិញទេ
  if (standalone && fromUrl === localStorage.getItem('forgotten')) fromUrl = '';
  // ក្នុង Safari QR ថ្មីឈ្នះ; ក្នុងកម្មវិធីលើអេក្រង់ URL អាចចាស់ ដូច្នេះកូដដែលរក្សាទុកឈ្នះ
  const link = standalone ? stored || fromUrl : fromUrl || stored;
  if (link && link !== stored) localStorage.setItem('link', link);
  return link;
}

function loadHistory() {
  try { return JSON.parse(localStorage.getItem('history')) || []; } catch { return []; }
}

// ─── Private Key ───

function decode64(text) {
  return Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}

async function decryptSeed(link, password) {
  const blob = decode64(link.slice(2));
  const base = await crypto.subtle.importKey('raw', bytes(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: blob.slice(0, 16), iterations: ITERATIONS },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(16, 28) }, key, blob.slice(28)));
}

const publicBytes = Uint8Array.from(PUBLIC_KEY.match(/../g), h => parseInt(h, 16));

async function importSigner(seed) {
  const url64 = data => btoa(String.fromCharCode(...data)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const verifier = await crypto.subtle.importKey('raw', publicBytes, 'Ed25519', false, ['verify']);
  let key;
  try {
    const prefix = [0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20];
    key = await crypto.subtle.importKey('pkcs8', new Uint8Array([...prefix, ...seed]), 'Ed25519', false, ['sign']);
  } catch {
    key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', d: url64(seed), x: url64(publicBytes) }, 'Ed25519', false, ['sign']);
  }
  // ហត្ថលេខានីមួយៗត្រូវពិនិត្យដោយ Public Key ដូចក្នុងកម្មវិធី មុនបង្ហាញ
  const sign = async text => {
    const signature = await crypto.subtle.sign('Ed25519', key, bytes(text));
    if (!await crypto.subtle.verify('Ed25519', verifier, signature, bytes(text))) throw new Error('ហត្ថលេខាមិនត្រូវនឹងកម្មវិធី');
    return base32(new Uint8Array(signature));
  };
  await sign('A2-PHONE-TEST');
  return sign;
}

function base32(data) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0, text = '';
  for (const byte of data) {
    value = (value << 8 | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) text += alphabet[value >> (bits -= 5) & 31];
  }
  return bits ? text + alphabet[value << (5 - bits) & 31] : text;
}

// ─── Key (ដូច license_key.py) ───

function cleanGmail(text) {
  const gmail = text.replace(/\s+/g, '').toLowerCase();
  return /^[a-z0-9][a-z0-9._+-]*@gmail\.com$/.test(gmail) ? gmail : '';
}

// 012 345 678, 12345678 និង +855 12-345-678 គឺលេខតែមួយ
function cleanPhone(text) {
  text = text.replace(/[០-៩]/g, d => d.charCodeAt(0) - 0x17e0).replace(/[\s().-]/g, '').replace(/^00/, '+');
  if (!/^\+?[0-9]+$/.test(text)) return '';
  let digits = text.replace('+', '');
  if (text[0] !== '+' && (digits[0] === '0' || digits.length <= 9)) digits = '855' + digits;
  digits = digits.replace(/^8550/, '855');
  return /^(?:855[1-9][0-9]{7,8}|(?!855|0)[0-9]{8,15})$/.test(digits) ? '+' + digits : '';
}

function cleanTelegram(text) {
  const name = text.replace(/\s+/g, '').replace(/^(?:https?:\/\/)?(?:www\.)?(?:t|telegram)\.me\/|^@/i, '').replace(/\/+$/, '');
  return /^[A-Za-z][A-Za-z0-9_]{3,31}$/.test(name) ? '@' + name.toLowerCase() : cleanPhone(text);
}

// បំបែកសារអតិថិជនទៅតាមប្រអប់។ តម្លៃខុសក៏ដាក់ក្នុងប្រអប់ដែរ ដើម្បីឱ្យ Admin ឃើញ និងកែ
function readLine(line) {
  const found = {};
  let rest = line.replace(/[`*]/g, '');
  for (const [name, label] of [['phone', 'Phone'], ['telegram', 'Telegram']]) {
    rest = rest.replace(new RegExp(`\\b${label}\\s*:(.*?)(?=\\||$|\\b(?:Phone|Telegram|Gmail|Machine ID)\\s*:)`, 'i'), (_, value) => {
      found[name] = (name === 'telegram' ? value.split(')')[0] : value).trim();
      return ' ';
    });
  }
  const email = /[^\s|():,;]+@[^\s|():,;]+/.exec(rest);
  if (email) {
    found.gmail = email[0];
    rest = rest.split(email[0]).join(' ');
  }
  const ids = rest.match(/RESET-[0-9A-F]{16}-[0-9A-F]{8}(?![0-9A-F])/gi)
    || rest.match(/(?<![0-9A-Za-z])[0-9A-Fa-f]{16}(?![0-9A-Za-z])/g)
    || rest.match(/[0-9A-Za-z]*[0-9A-Fa-f]{8}[0-9A-Za-z]*/g);
  if (ids) found.id = ids.join(' ').toUpperCase();
  return found;
}

function parseMessage(text) {
  const customers = [];
  let current = null;
  for (const line of text.split(/[\r\n]+/)) {
    const found = Object.entries(readLine(line)).filter(([, value]) => value);
    if (!found.length) continue;
    // ព័ត៌មានអាចនៅបន្ទាត់ផ្សេងគ្នា; អ្វីដែលមានរួចហើយ មានន័យថាជាអតិថិជនបន្ទាប់
    if (!current || found.some(([name]) => current[name])) customers.push(current = {});
    Object.assign(current, Object.fromEntries(found));
  }
  return customers;
}

// អ្វីដែល Admin ដាក់ក្នុងប្រអប់ -> តម្លៃសម្រាប់ចុះហត្ថលេខា និងឈ្មោះប្រអប់ដែលខុស
function checkCustomer(raw) {
  const id = raw.id.replace(/\s+/g, '').toUpperCase();
  const reset = /^RESET-([0-9A-F]{16})-([0-9A-F]{8})$/.exec(id);
  if (reset) return { reset: [reset[1], reset[2]], gmail: cleanGmail(raw.gmail), wrong: [] };
  const c = { hwid: id, gmail: cleanGmail(raw.gmail), phone: cleanPhone(raw.phone), telegram: cleanTelegram(raw.telegram) };
  // មាន Phone ឬ Telegram ត្រូវគ្រប់ទាំង ៣ កុំឱ្យចេញ Key ជំនាន់ចាស់ដោយស្ងាត់ៗ
  const full = Boolean(raw.phone || raw.telegram);
  const wrong = ['gmail', 'phone', 'telegram'].filter(name => !c[name] && (raw[name] || full));
  if (!/^[0-9A-F]{16}$/.test(id)) wrong.unshift('id');
  return { ...c, wrong };
}

const two = n => String(n).padStart(2, '0');
const stamp = d => `${d.getFullYear()}${two(d.getMonth() + 1)}${two(d.getDate())}${two(d.getHours())}`;
const readable = d => `${two(d.getDate())}-${two(d.getMonth() + 1)}-${d.getFullYear()} ${two(d.getHours())}:${two(d.getMinutes())}`;

const DEFAULT_IDLE_DAYS = 30;
const idleDays = key => Number((/^A5-[0-9A-F]{16}-\d{10}-(\d{2})-/.exec(key) || [])[1] || DEFAULT_IDLE_DAYS);

async function makeKey(sign, hwid, expiry, gmail, phone, telegram, days) {
  const full = Boolean(gmail && phone && telegram);
  // A5 តែពេលចំនួនថ្ងៃមិនមែន 30 ដូច្នេះ Key ធម្មតានៅប្រើបានក្នុង v1.11.0
  const head = full && days !== DEFAULT_IDLE_DAYS ? `A5-${hwid}-${expiry}-${two(days)}`
    : `${full ? 'A4' : gmail ? 'A3' : 'A2'}-${hwid}-${expiry}`;
  return `${head}-${await sign(full ? [head, gmail, phone, telegram].join('|') : gmail ? `${head}-${gmail}` : head)}`;
}

const makeReset = async (sign, hwid, challenge) => 'RC-' + await sign(`RESET-${hwid}-${challenge}`);

// ─── QR Google Authenticator ───

// គណនាពី Key ដូច authenticator_secret ក្នុង license_key.py ដូច្នេះកម្មវិធីទទួលលេខកូដពី QR នេះ
async function authenticatorSecret(key) {
  if (!/^A[2-5]-[0-9A-F]{16}-\d{10}(-\d{2})?-[A-Z2-7]{103}$/.test(key)) return '';
  const hmac = await crypto.subtle.importKey('raw', bytes('A2 Google Authenticator'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return base32(new Uint8Array(await crypto.subtle.sign('HMAC', hmac, bytes(key))).slice(0, 20));
}

function authenticatorUri(secret, account) {
  const issuer = encodeURIComponent('YouTube Downloader 2026');
  return `otpauth://totp/${issuer}:${encodeURIComponent(account).replace(/%40/g, '@')}?secret=${secret}&issuer=${issuer}`;
}

// QR Code (byte mode, កម្រិតកែកំហុស M, version 1-15) គូរក្នុងទូរស័ព្ទ មិនផ្ញើទៅ Website ណាទេ
const QR_ECC = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24];
const QR_BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10];

function gfMultiply(a, b) {
  let product = 0;
  for (let i = 7; i >= 0; i--) product = product << 1 ^ (product >> 7) * 0x11d ^ (b >> i & 1) * a;
  return product;
}

function reedSolomon(data, degree) {
  const divisor = Array(degree).fill(0);
  divisor[degree - 1] = 1;
  for (let i = 0, root = 1; i < degree; i++, root = gfMultiply(root, 2)) {
    for (let j = 0; j < degree; j++) divisor[j] = gfMultiply(divisor[j], root) ^ (j + 1 < degree ? divisor[j + 1] : 0);
  }
  const rest = Array(degree).fill(0);
  for (const byte of data) {
    const factor = byte ^ rest.shift();
    rest.push(0);
    divisor.forEach((d, i) => { rest[i] ^= gfMultiply(d, factor); });
  }
  return rest;
}

function qrMatrix(text) {
  const data = [...bytes(text)];
  const rawBytes = v => {
    const align = v > 1 ? Math.floor(v / 7) + 2 : 0;
    return ((16 * v + 128) * v + 64 - (align ? (25 * align - 10) * align - 55 : 0) - (v >= 7 ? 36 : 0)) >> 3;
  };
  let version = 1;
  while (version <= 15 && data.length + (version < 10 ? 2 : 3) > rawBytes(version) - QR_ECC[version - 1] * QR_BLOCKS[version - 1]) version++;
  if (version > 15) throw new Error('ទិន្នន័យ QR វែងពេក');
  const ecc = QR_ECC[version - 1], blockCount = QR_BLOCKS[version - 1], total = rawBytes(version);

  let bits = '0100' + data.length.toString(2).padStart(version < 10 ? 8 : 16, '0') + data.map(b => b.toString(2).padStart(8, '0')).join('') + '0000';
  bits = bits.padEnd(Math.ceil(bits.length / 8) * 8, '0').slice(0, (total - ecc * blockCount) * 8);
  const words = bits.match(/.{8}/g).map(b => parseInt(b, 2));
  for (let pad = 0xec; words.length < total - ecc * blockCount; pad ^= 0xec ^ 0x11) words.push(pad);

  const short = Math.floor(total / blockCount) - ecc, shortBlocks = blockCount - total % blockCount;
  const blocksData = [], blocksEcc = [];
  for (let i = 0, at = 0; i < blockCount; i++) {
    const part = words.slice(at, at += short + (i >= shortBlocks ? 1 : 0));
    blocksData.push(part);
    blocksEcc.push(reedSolomon(part, ecc));
  }
  const stream = [];
  for (let i = 0; i <= short; i++) for (const b of blocksData) if (i < b.length) stream.push(b[i]);
  for (let i = 0; i < ecc; i++) for (const b of blocksEcc) stream.push(b[i]);

  const size = version * 4 + 17;
  const dark = Array.from({ length: size }, () => Array(size).fill(false));
  const fixed = Array.from({ length: size }, () => Array(size).fill(false));
  const set = (x, y, on) => { if (x >= 0 && y >= 0 && x < size && y < size) { dark[y][x] = on; fixed[y][x] = true; } };
  for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      const ring = Math.max(Math.abs(dx), Math.abs(dy));
      set(cx + dx, cy + dy, ring !== 2 && ring !== 4);
    }
  }
  if (version > 1) {
    const count = Math.floor(version / 7) + 2;
    const step = Math.ceil((version * 4 + 4) / (count * 2 - 2)) * 2;
    const places = [6, ...Array.from({ length: count - 1 }, (_, i) => size - 7 - (count - 2 - i) * step)];
    places.forEach((y, i) => places.forEach((x, j) => {
      if (i === 0 && j === 0 || i === 0 && j === count - 1 || i === count - 1 && j === 0) return;
      for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(x + dx, y + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }));
  }
  if (version >= 7) {
    let rest = version;
    for (let i = 0; i < 12; i++) rest = rest << 1 ^ (rest >> 11) * 0x1f25;
    const info = version << 12 | rest;
    for (let i = 0; i < 18; i++) {
      const a = size - 11 + i % 3, b = Math.floor(i / 3), on = (info >> i & 1) === 1;
      set(a, b, on);
      set(b, a, on);
    }
  }
  const format = 0x5412; // កម្រិត M, mask 0
  const bit = i => (format >> i & 1) === 1;
  for (let i = 0; i <= 5; i++) set(8, i, bit(i));
  set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
  for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
  for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
  for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
  set(8, size - 8, true);

  let index = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) for (let j = 0; j < 2; j++) {
      const x = right - j, y = (right + 1 & 2) === 0 ? size - 1 - step : step;
      if (fixed[y][x]) continue;
      const on = index < stream.length * 8 && (stream[index >> 3] >> 7 - (index & 7) & 1) === 1;
      index++;
      dark[y][x] = on !== ((x + y) % 2 === 0);
    }
  }
  return dark;
}

function qrCanvas(text) {
  const matrix = qrMatrix(text), scale = 10, margin = 4;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = (matrix.length + 2 * margin) * scale;
  const pen = canvas.getContext('2d');
  pen.fillStyle = '#fff';
  pen.fillRect(0, 0, canvas.width, canvas.height);
  pen.fillStyle = '#000';
  matrix.forEach((row, y) => row.forEach((on, x) => { if (on) pen.fillRect((x + margin) * scale, (y + margin) * scale, scale, scale); }));
  return canvas;
}

// ─── ផ្ទាំង ───

function element(tag, text, className, onclick) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  if (onclick) { node.type = 'button'; node.onclick = onclick; }
  return node;
}

async function copy(text, button) {
  const label = button.dataset.label || (button.dataset.label = button.textContent);
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = '✓ បានចម្លង';
  } catch {
    button.textContent = 'ចម្លងមិនបាន';
  }
  setTimeout(() => { button.textContent = label; }, 1500);
}

const FIELDS = [
  ['id', 'Machine ID (ឬ RESET-...)', { autocapitalize: 'characters' }],
  ['gmail', 'Gmail', { inputmode: 'email', placeholder: 'example@gmail.com' }],
  ['phone', 'Phone', { type: 'tel', placeholder: '012345678' }],
  ['telegram', 'Telegram', { placeholder: '@username ឬលេខ' }],
];
const NAMES = { id: 'Machine ID', gmail: 'Gmail', phone: 'Phone', telegram: 'Telegram' };
const RULES = { id: 'Machine ID ត្រូវមាន ១៦ តួ (0-9, A-F)', gmail: 'Gmail ត្រូវបញ្ចប់ដោយ @gmail.com', phone: 'Phone មិនត្រឹមត្រូវ ឬនៅទទេ', telegram: 'Telegram ត្រូវជា @username ឬលេខទូរស័ព្ទ' };
let blocks = [];

function addBlock() {
  const node = element('div', '', 'customer');
  const head = element('div', '', 'customer-head');
  const title = element('span', '');
  const block = { node, title, inputs: {} };
  block.remove = element('button', '✕', '', () => {
    blocks = blocks.filter(b => b !== block);
    node.remove();
    numberBlocks();
  });
  head.append(title, block.remove);
  const grid = element('div', '', 'grid');
  for (const [name, text, attributes] of FIELDS) {
    const label = element('label', text);
    const input = document.createElement('input');
    for (const [key, value] of Object.entries({ autocomplete: 'off', autocapitalize: 'off', autocorrect: 'off', spellcheck: 'false', ...attributes })) input.setAttribute(key, value);
    input.oninput = () => input.removeAttribute('aria-invalid');
    input.onpaste = event => {
      const text = event.clipboardData ? event.clipboardData.getData('text') : '';
      const found = parseMessage(text);
      const single = found.length === 1 && Object.keys(found[0]).length === 1;
      if (!found.length || single && !/[:\r\n]./.test(text.trim())) return;
      event.preventDefault();
      fill(found, block);
    };
    label.append(input);
    if (name === 'id' || name === 'gmail') label.className = 'wide';
    grid.append(label);
    block.inputs[name] = input;
  }
  node.append(head, grid);
  $('customers').append(node);
  blocks.push(block);
  numberBlocks();
  return block;
}

function numberBlocks() {
  blocks.forEach((b, i) => {
    b.title.textContent = `អតិថិជនទី ${i + 1}`;
    b.title.parentNode.hidden = blocks.length < 2;
    b.remove.setAttribute('aria-label', `ដកអតិថិជនទី ${i + 1} ចេញ`);
  });
}

function clearBlocks() {
  blocks = [];
  $('customers').replaceChildren();
  addBlock();
}

const readBlock = b => Object.fromEntries(Object.entries(b.inputs).map(([name, input]) => [name, input.value.trim()]));
const isEmpty = b => Object.values(readBlock(b)).every(value => !value);

function fill(customers, target) {
  const free = target ? [target] : blocks.filter(isEmpty);
  for (const customer of customers) {
    const block = free.shift() || addBlock();
    for (const [name, input] of Object.entries(block.inputs)) {
      // សារដែលមាន Machine ID ជាអតិថិជនថ្មី កុំឱ្យនៅសល់ព័ត៌មានអតិថិជនមុន
      if (customer.id || customer[name]) input.value = customer[name] || '';
      input.removeAttribute('aria-invalid');
    }
  }
}

function pasteMessage(text) {
  const found = parseMessage(text);
  $('error').textContent = found.length ? '' : 'រកមិនឃើញព័ត៌មានអតិថិជនក្នុងសារដែលបានចម្លងទេ។ សូមបំពេញប្រអប់ដោយដៃ។';
  if (!found.length) return;
  if (!blocks.some(isEmpty)) clearBlocks();
  fill(found);
}

async function shareQr(canvas) {
  const blob = await new Promise(resolve => canvas.toBlob(resolve, 'image/png'));
  const file = new File([blob], 'Google-Authenticator-QR.png', { type: 'image/png' });
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    await navigator.share({ files: [file] }).catch(() => {});
    return;
  }
  const link = element('a', '');
  link.href = URL.createObjectURL(blob);
  link.download = file.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

// tg:// បើកកម្មវិធី Telegram ក្នុងទូរស័ព្ទផ្ទាល់ មិនឆ្លងកាត់ Website ទេ ដូច្នេះ Key មិនចេញទៅក្រៅ
function chatLink(telegram, text) {
  const to = telegram[0] === '@' ? `domain=${telegram.slice(1)}` : `phone=${telegram.replace(/\D/g, '')}`;
  return `tg://resolve?${to}&text=${encodeURIComponent(text)}`;
}

function customerMessage(code, gmail, secret) {
  return ['🔑 YouTube Downloader 2026', 'Activation Key:', code, '',
    /^A[45]-/.test(code) ? `១. បញ្ចូល Gmail ${gmail}, Phone និង Telegram ដូចដែលបានផ្ញើមក រួចបិទភ្ជាប់ Key ហើយចុច Activate។` : '១. បិទភ្ជាប់ Key ក្នុងកម្មវិធី ហើយចុច Activate។',
    '២. បើក Google Authenticator ចុច + > Scan a QR code ហើយ Scan រូប QR (ដូច QR ក្នុងកម្មវិធី)។ បើ Scan មិនបាន វាយ Setup key:', secret,
    '៣. បញ្ចូលលេខកូដ ៦ ខ្ទង់។', '', 'ត្រូវការកម្មវិធី v1.13.0 ឡើងទៅ។ កុំផ្ញើសារនេះទៅអ្នកដទៃ។'].join('\n');
}

async function addQr(box, customer, code, open) {
  const secret = await authenticatorSecret(code);
  if (!secret) return;
  const holder = element('div', '', 'qr');
  const row = element('div', '', 'row');
  const show = () => {
    if (holder.firstChild) { holder.replaceChildren(); toggle.textContent = 'បង្ហាញ QR'; return; }
    const canvas = qrCanvas(authenticatorUri(secret, customer.gmail || customer.id));
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'QR Google Authenticator');
    holder.append(canvas, element('p', `Google Authenticator · ${customer.gmail || customer.id} · មិនប្រើ ${idleDays(code)} ថ្ងៃ សួរលេខកូដ`, 'small'), element('button', 'ផ្ញើ QR', 'send', () => shareQr(canvas)));
    toggle.textContent = 'លាក់ QR';
  };
  const toggle = element('button', 'បង្ហាញ QR', '', show);
  row.append(toggle);
  const contacts = [...new Set([customer.telegram, customer.phone].filter(Boolean))];
  const openChat = to => element('button', `ផ្ញើ Key ទៅ ${to}`, 'send', () => { location.href = chatLink(to, customerMessage(code, customer.gmail, secret)); });
  row.append(...contacts.slice(0, 1).map(openChat));
  box.append(row);
  if (contacts.length > 1) {
    const second = element('div', '', 'row');
    second.append(openChat(contacts[1]));
    box.append(second);
  }
  if (contacts.length) box.append(element('p', 'សូមពិនិត្យឈ្មោះក្នុង Telegram មុនផ្ញើ។ បើរកមិនឃើញ ឬជាមនុស្សផ្សេង សូមប្រើលេខទូរស័ព្ទ ឬសុំ @username ពីអតិថិជន។', 'small note-send'));
  box.append(holder);
  if (open) show();
}

function card(heading, customer, code, warning, open) {
  const box = element('div', '', 'card');
  box.append(element('p', heading, 'small'));
  const grid = element('dl', '', 'grid');
  for (const [name, value] of Object.entries(customer)) {
    const cell = element('div', '', name === 'id' || name === 'gmail' ? 'wide' : '');
    cell.append(element('dt', NAMES[name]), element('dd', value || '-'));
    grid.append(cell);
  }
  box.append(grid);
  if (warning) box.append(element('p', warning, 'note'));
  box.append(element('div', code, 'key'));
  const row = element('div', '', 'row');
  row.append(element('button', 'ចម្លង (Copy)', '', e => copy(code, e.currentTarget)));
  if (navigator.share) {
    row.append(element('button', 'ផ្ញើ (Telegram...)', 'send', () => navigator.share({ text: code }).catch(() => {})));
  }
  box.append(row);
  addQr(box, customer, code, open);
  return box;
}

const details = r => ({ id: r.hwid, gmail: r.gmail, phone: r.phone, telegram: r.telegram });
const SEARCHES = ['id', 'gmail', 'phone', 'telegram'];

function matchesSearch(r) {
  const query = Object.fromEntries(SEARCHES.map(name => [name, $(`search-${name}`).value.replace(/\s+/g, '').toLowerCase()]));
  // លេខក្នុងប្រវត្តិជា +855... ដូច្នេះ 012 345 678 ត្រូវស្វែងរកដោយគ្មាន 0 ខាងមុខ
  const digits = text => text.replace(/[០-៩]/g, d => d.charCodeAt(0) - 0x17e0).replace(/[().-]/g, '').replace(/^0(?=\d)/, '');
  const has = (value, part) => (value || '').toLowerCase().includes(part);
  return has(r.hwid, query.id) && has(r.gmail, query.gmail) && has(r.phone, digits(query.phone))
    && (has(r.telegram, query.telegram) || /^[+\d០-៩]/.test(query.telegram) && has(r.telegram, digits(query.telegram)));
}

function showHistory() {
  const all = loadHistory();
  const rows = all.filter(matchesSearch).reverse();
  $('history').replaceChildren(...rows.slice(0, 50).map(r => card(`${readable(new Date(r.at))} · Google Authenticator៖ ${idleDays(r.key)} ថ្ងៃ`, details(r), r.key)));
  if (!rows.length) $('history').append(element('p', all.length ? 'រកមិនឃើញទេ។' : 'មិនទាន់មានប្រវត្តិទេ។', 'small'));
  if (rows.length > 50) $('history').append(element('p', `បង្ហាញ ៥០ ចុងក្រោយ ក្នុងចំណោម ${rows.length}។ សូមស្វែងរក ឬនាំចេញ CSV ដើម្បីមើលទាំងអស់។`, 'small'));
}

async function generate() {
  $('error').textContent = '';
  $('output').replaceChildren();
  const sign = signer;
  const used = blocks.filter(b => !isEmpty(b));
  if (!used.length) {
    $('error').textContent = 'សូមបិទភ្ជាប់សារអតិថិជន ឬបំពេញ Machine ID ជាមុនសិន។';
    return;
  }
  const checked = used.map(b => checkCustomer(readBlock(b)));
  const problems = [];
  checked.forEach((c, i) => {
    for (const input of Object.values(used[i].inputs)) input.removeAttribute('aria-invalid');
    for (const name of c.wrong) {
      used[i].inputs[name].setAttribute('aria-invalid', 'true');
      problems.push((blocks.length > 1 ? `អតិថិជនទី ${blocks.indexOf(used[i]) + 1}៖ ` : '') + RULES[name]);
    }
  });
  if (problems.length) {
    $('error').textContent = problems.join('\n');
    return;
  }
  const customers = checked.filter(c => !c.reset).map(({ hwid, gmail, phone, telegram }) => ({ hwid, gmail, phone, telegram }));
  const old = customers.filter(c => !c.phone);
  if (old.length && !confirm(`គ្មាន Phone និង Telegram សម្រាប់៖\n${old.map(c => c.hwid).join('\n')}\n\nនេះនឹងបង្កើត Key ជំនាន់ចាស់ ដែលប្រើបានយូរបំផុតត្រឹម ${OLD_KEY_LAST_DAY} ហើយ Google Authenticator នៅ ${DEFAULT_IDLE_DAYS} ថ្ងៃ។ បន្តទេ?`)) return;
  const history = loadHistory();
  for (const { reset: [hwid, challenge], gmail } of checked.filter(c => c.reset)) {
    const known = [...new Set(history.filter(r => r.hwid === hwid && r.gmail).map(r => r.gmail))];
    const code = await makeReset(sign, hwid, challenge);
    $('output').append(card('លេខកូដដោះសោ Google Authenticator (ប្រើបានតែម្តង)', { id: hwid, gmail }, code,
      `មុនផ្ញើ សូមប្រាកដថាអ្នកសុំជាម្ចាស់ពិត។ Gmail ក្នុងប្រវត្តិទូរស័ព្ទនេះ៖ ${known.join(', ') || 'គ្មាន (អាចមានក្នុងប្រវត្តិលើកុំព្យូទ័រ)'}`));
  }
  if (!customers.length) return;
  const now = new Date();
  const end = new Date(now.getTime() + Number($('period').value) * 3600000);
  // Key កត់ត្រឹមម៉ោង ដូច្នេះបង្គត់ឡើង ដើម្បីកុំឱ្យខ្លីជាងរយៈពេលដែលជ្រើស
  if (end.getMinutes() || end.getSeconds() || end.getMilliseconds()) end.setHours(end.getHours() + 1, 0, 0, 0);
  const made = [];
  for (const c of customers) made.push({ ...c, key: await makeKey(sign, c.hwid, stamp(end), c.gmail, c.phone, c.telegram, Number($('idle').value)), at: now.getTime() });
  const limit = `${$('period').selectedOptions[0].text}${$('period').value === '876000' ? '' : ` (ដល់ ${two(end.getDate())}-${two(end.getMonth() + 1)}-${end.getFullYear()} ម៉ោង ${two(end.getHours())}:00)`}`;
  for (const r of made) $('output').append(card(`សុពលភាព៖ ${limit} · Google Authenticator៖ ${idleDays(r.key)} ថ្ងៃ`, details(r), r.key,
    /^A[45]-/.test(r.key) ? '' : `Key ជំនាន់ចាស់៖ សារនេះគ្មាន Phone និង Telegram ដូច្នេះប្រើបានយូរបំផុតត្រឹម ${OLD_KEY_LAST_DAY}។ សូមឱ្យអតិថិជន Update កម្មវិធី រួចផ្ញើសារថ្មីមក។`, true));
  try {
    localStorage.setItem('history', JSON.stringify([...loadHistory(), ...made]));
  } catch {
    $('error').textContent = 'Key ត្រឹមត្រូវ ប៉ុន្តែមិនអាចរក្សាទុកប្រវត្តិបានទេ។';
  }
  showHistory();
}

// (ប្រភេទ, រយៈពេល, ប្រើបានដល់, ស្ថានភាព) ដូច validity ក្នុង key_generator.py
function validity(r) {
  const found = /^(A[2-5])-[0-9A-F]{16}-(\d{4})(\d{2})(\d{2})(\d{2})-/.exec(r.key);
  if (!found) return ['', '', '', ''];
  let end = new Date(found[2], found[3] - 1, found[4], found[5]);
  if (found[1] < 'A4') {
    const [day, month, year] = OLD_KEY_LAST_DAY.split('-');
    end = new Date(Math.min(end, new Date(year, month - 1, Number(day) + 1)));
  }
  const hours = end > r.at ? Math.max(1, Math.floor((end - r.at) / 3600000)) : 0;
  const length = hours > 24 * 3650 ? 'Lifetime' : hours >= 24 ? `${Math.round(hours / 24)} ថ្ងៃ` : hours > 0 ? `${hours} ម៉ោង` : '';
  return [found[1], length, readable(end), end > new Date() ? 'នៅប្រើបាន' : 'ផុតកំណត់'];
}

function csv(rows) {
  // ="..." ធ្វើឱ្យ Excel ទុកលេខ 0 ខាងមុខ និង @ ជាអក្សរ
  const asText = value => value ? `="${value}"` : '';
  const cell = value => /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
  const table = [['លេខរៀង', 'Machine ID', 'License Key', 'កាលបរិច្ឆេទបង្កើត', 'Gmail', 'Phone', 'Telegram', 'Google Authenticator (ថ្ងៃ)', 'ប្រភេទ Key', 'សុពលភាព', 'ប្រើបានដល់', 'ស្ថានភាព'],
    ...rows.map((r, i) => [String(i + 1), r.hwid, r.key, readable(new Date(r.at)), r.gmail, asText(r.phone), asText(r.telegram), String(idleDays(r.key)), ...validity(r)])];
  return '\ufeff' + table.map(row => row.map(cell).join(',')).join('\r\n') + '\r\n';
}

async function exportCsv() {
  const rows = loadHistory();
  if (!rows.length) return;
  const file = new File([csv(rows)], `Key_History_${stamp(new Date())}.csv`, { type: 'text/csv' });
  if (navigator.canShare && navigator.canShare({ files: [file] })) {
    await navigator.share({ files: [file] }).catch(() => {});
    return;
  }
  const link = element('a', '');
  link.href = URL.createObjectURL(file);
  link.download = file.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

function render() {
  const link = savedLink();
  $('setup').hidden = Boolean(link);
  $('unlock').hidden = !link || Boolean(signer);
  $('app').hidden = $('lock').hidden = !signer;
  $('install').hidden = !link || standalone || !/iPhone|iPad|iPod/.test(navigator.userAgent);
  if (signer) showHistory();
}

function lock() {
  signer = null;
  clearBlocks();
  for (const name of SEARCHES) $(`search-${name}`).value = '';
  $('output').replaceChildren();
  $('history').replaceChildren();
  $('error').textContent = $('message').textContent = '';
  render();
}

$('setup').onsubmit = event => {
  event.preventDefault();
  const link = parseLink($('link-code').value);
  $('message').textContent = link ? '' : 'កូដភ្ជាប់មិនត្រឹមត្រូវទេ។ សូមចម្លងកូដទាំងមូល។';
  if (!link) return;
  localStorage.setItem('link', link);
  $('link-code').value = '';
  render();
};

$('unlock').onsubmit = async event => {
  event.preventDefault();
  const button = $('unlock-button');
  button.disabled = true;
  button.textContent = 'កំពុងបើកសោ...';
  $('message').textContent = '';
  let seed = null;
  try {
    seed = await decryptSeed(savedLink(), $('password').value);
  } catch {
    $('message').textContent = 'ពាក្យសម្ងាត់មិនត្រឹមត្រូវ។';
  }
  if (seed) {
    try {
      signer = await importSigner(seed);
      if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
    } catch (error) {
      $('message').textContent = `ទូរស័ព្ទនេះមិនអាចបង្កើត Key បានទេ។ សូម Update iOS (17 ឡើងទៅ) ឬ Chrome។ (${error.message || error.name})`;
    }
    seed.fill(0);
  }
  $('password').value = '';
  button.disabled = false;
  button.textContent = 'បើកសោ';
  render();
};

$('forget').onclick = () => {
  if (!confirm('ដកការភ្ជាប់ចេញពីទូរស័ព្ទនេះ? អ្នកត្រូវ Scan QR Code ពីកុំព្យូទ័រម្តងទៀតដើម្បីប្រើវិញ។ ប្រវត្តិមិនត្រូវបានលុបទេ។ បើឈប់ប្រើទូរស័ព្ទនេះ សូមលុបរូបតំណាងលើអេក្រង់ផង។')) return;
  localStorage.setItem('forgotten', savedLink());
  localStorage.removeItem('link');
  history.replaceState(null, '', location.pathname);
  $('message').textContent = '';
  render();
};
$('lock').onclick = lock;
$('copy-link').onclick = event => copy(savedLink(), event.currentTarget);
$('paste').onclick = async () => {
  let text;
  try { text = await navigator.clipboard.readText(); } catch {
    $('error').textContent = 'មិនអាចអាន Clipboard បានទេ។ សូមចុចឱ្យជាប់ក្នុងប្រអប់ Machine ID រួចជ្រើស Paste។';
    return;
  }
  pasteMessage(text);
};
$('clear').onclick = () => {
  clearBlocks();
  $('error').textContent = '';
  $('output').replaceChildren();
};
$('generate').onclick = async () => {
  $('generate').disabled = true;
  try { await generate(); } catch (error) { $('error').textContent = `បង្កើតមិនបាន៖ ${error.message || error.name}`; }
  $('generate').disabled = false;
};
const showIdleNote = () => {
  $('idleNote').textContent = `បើអតិថិជនមិនប្រើកម្មវិធី ${$('idle').value} ថ្ងៃ វានឹងសួរលេខកូដ ៦ ខ្ទង់ពី Google Authenticator។ ដើម្បីប្រើ Key និង QR នេះ អតិថិជនត្រូវការកម្មវិធី v1.13.0 ឡើងទៅ។`;
};
$('idle').onchange = showIdleNote;
showIdleNote();
$('add').onclick = () => addBlock().inputs.id.focus();
for (const name of SEARCHES) $(`search-${name}`).oninput = showHistory;
$('export').onclick = exportCsv;
$('delete').onclick = () => {
  if (!confirm('លុបប្រវត្តិទាំងអស់ក្នុងទូរស័ព្ទនេះ? មិនអាចយកមកវិញបានទេ។')) return;
  localStorage.removeItem('history');
  showHistory();
};
$('theme').onclick = () => {
  const light = document.documentElement.classList.toggle('light');
  localStorage.setItem('theme', light ? 'light' : 'dark');
};
document.documentElement.classList.toggle('light', localStorage.getItem('theme') === 'light');
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (signer && Date.now() - hiddenAt > LOCK_AFTER) lock();
});
window.addEventListener('hashchange', lock);
clearBlocks();
render();
