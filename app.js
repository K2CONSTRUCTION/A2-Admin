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

// ─── Key (ដូច license_key.py និង parse_customers ក្នុង key_generator.py) ───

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

function readContact(line) {
  const phone = /\bPhone:([^|]*)/i.exec(line);
  const telegram = /\bTelegram:([^|)]*)/i.exec(line);
  return { phone: phone ? cleanPhone(phone[1]) : '', telegram: telegram ? cleanTelegram(telegram[1]) : '' };
}

function parseCustomers(text) {
  const customers = [], wrong = [];
  for (const line of text.split('\n').map(l => l.trim()).filter(Boolean)) {
    const email = /[^\s|():,;]+@[^\s|():,;]+/.exec(line);
    const gmail = email ? cleanGmail(email[0]) : '';
    // Telegram: @username មិនមែនជា Email ឬ Machine ID ទេ
    const plain = line.replace(/\bTelegram:\s*@\w*/gi, '');
    const rest = email ? plain.split(email[0]).join(' ') : plain;
    const ids = rest.match(/(?<![0-9A-Za-z])[0-9A-Fa-f]{16}(?![0-9A-Za-z])/g) || [];
    const { phone, telegram } = readContact(line);
    // បើសារមាន Phone ឬ Telegram ត្រូវត្រឹមត្រូវទាំង ៣ កុំឱ្យចេញ Key ជំនាន់ចាស់ដោយស្ងាត់ៗ
    const complete = Boolean(gmail && phone && telegram) || !/\b(?:Phone|Telegram):/i.test(line);
    if (ids.length === 1 && Boolean(gmail) === plain.includes('@') && complete) customers.push({ hwid: ids[0].toUpperCase(), gmail, phone, telegram });
    else if (ids.length || line.includes('@') || !line.includes(' ') || /[0-9A-Fa-f]{8,}/.test(line)) wrong.push(line);
  }
  return { customers, wrong };
}

function parseResets(text) {
  return [...text.toUpperCase().matchAll(/RESET-([0-9A-F]{16})-([0-9A-F]{8})(?![0-9A-F])/g)].map(m => [m[1], m[2]]);
}

const two = n => String(n).padStart(2, '0');
const stamp = d => `${d.getFullYear()}${two(d.getMonth() + 1)}${two(d.getDate())}${two(d.getHours())}`;
const readable = d => `${two(d.getDate())}-${two(d.getMonth() + 1)}-${d.getFullYear()} ${two(d.getHours())}:${two(d.getMinutes())}`;

async function makeKey(sign, hwid, expiry, gmail, phone, telegram) {
  const full = Boolean(gmail && phone && telegram);
  const head = `${full ? 'A4' : gmail ? 'A3' : 'A2'}-${hwid}-${expiry}`;
  return `${head}-${await sign(full ? [head, gmail, phone, telegram].join('|') : gmail ? `${head}-${gmail}` : head)}`;
}

const makeReset = async (sign, hwid, challenge) => 'RC-' + await sign(`RESET-${hwid}-${challenge}`);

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

function card(lines, code, warning) {
  const box = element('div', '', 'card');
  for (const line of lines) box.append(element('p', line, 'small'));
  if (warning) box.append(element('p', warning, 'note'));
  box.append(element('div', code, 'key'));
  const row = element('div', '', 'row');
  row.append(element('button', 'ចម្លង (Copy)', '', e => copy(code, e.currentTarget)));
  if (navigator.share) {
    row.append(element('button', 'ផ្ញើ (Telegram...)', 'send', () => navigator.share({ text: code }).catch(() => {})));
  }
  box.append(row);
  return box;
}

const contact = r => [`Phone: ${r.phone || '-'}`, `Telegram: ${r.telegram || '-'}`];

function showHistory() {
  const query = $('search').value.trim().toLowerCase();
  // លេខក្នុងប្រវត្តិជា +855... ដូច្នេះ 012 345 678 ត្រូវស្វែងរកដោយគ្មាន 0 ខាងមុខ
  const phone = query.replace(/(\d)[\s-]+(?=\d)/g, '$1').replace(/^0(?=\d)/, '');
  const all = loadHistory();
  const rows = all.filter(r => [r.hwid, r.gmail, r.telegram].join(' ').toLowerCase().includes(query) || (r.phone || '').includes(phone)).reverse();
  $('history').replaceChildren(...rows.slice(0, 50).map(r =>
    card([readable(new Date(r.at)), `Machine ID: ${r.hwid}`, `Gmail: ${r.gmail || '-'}`, ...contact(r)], r.key)));
  if (!rows.length) $('history').append(element('p', all.length ? 'រកមិនឃើញទេ។' : 'មិនទាន់មានប្រវត្តិទេ។', 'small'));
  if (rows.length > 50) $('history').append(element('p', `បង្ហាញ ៥០ ចុងក្រោយ ក្នុងចំណោម ${rows.length}។ សូមស្វែងរក ឬនាំចេញ CSV ដើម្បីមើលទាំងអស់។`, 'small'));
}

async function generate() {
  $('error').textContent = '';
  $('output').replaceChildren();
  const text = $('customers').value;
  const sign = signer;
  const resets = parseResets(text);
  if (resets.length) {
    const history = loadHistory();
    for (const [hwid, challenge] of resets) {
      const known = [...new Set(history.filter(r => r.hwid === hwid && r.gmail).map(r => r.gmail))];
      const code = await makeReset(sign, hwid, challenge);
      $('output').append(card(['លេខកូដដោះសោ Google Authenticator (ប្រើបានតែម្តង)', `Machine ID: ${hwid}`], code,
        `មុនផ្ញើ សូមប្រាកដថាអ្នកសុំជាម្ចាស់ពិត។ Gmail ក្នុងប្រវត្តិទូរស័ព្ទនេះ៖ ${known.join(', ') || 'គ្មាន (អាចមានក្នុងប្រវត្តិលើកុំព្យូទ័រ)'}`));
    }
    return;
  }
  const { customers, wrong } = parseCustomers(text);
  if (wrong.length || !customers.length) {
    $('error').textContent = 'Machine ID ត្រូវមាន ១៦ តួ (0-9, A-F) Gmail ត្រូវបញ្ចប់ដោយ @gmail.com ហើយ Phone និង Telegram ត្រូវត្រឹមត្រូវ៖\n' + (wrong.length ? wrong.join('\n') : text.trim());
    return;
  }
  const now = new Date();
  const end = new Date(now.getTime() + Number($('period').value) * 3600000);
  const made = [];
  for (const c of customers) made.push({ ...c, key: await makeKey(sign, c.hwid, stamp(end), c.gmail, c.phone, c.telegram), at: now.getTime() });
  const limit = `${$('period').selectedOptions[0].text}${$('period').value === '876000' ? '' : ` (ដល់ ${two(end.getDate())}-${two(end.getMonth() + 1)}-${end.getFullYear()} ម៉ោង ${two(end.getHours())}:00)`}`;
  for (const r of made) $('output').append(card([`Machine ID: ${r.hwid}`, `Gmail: ${r.gmail || 'មិនភ្ជាប់ Gmail'}`, ...contact(r), `សុពលភាព៖ ${limit}`], r.key,
    r.key.startsWith('A4-') ? '' : `Key ជំនាន់ចាស់៖ សារនេះគ្មាន Phone និង Telegram ដូច្នេះប្រើបានយូរបំផុតត្រឹម ${OLD_KEY_LAST_DAY}។ សូមឱ្យអតិថិជន Update កម្មវិធី រួចផ្ញើសារថ្មីមក។`));
  try {
    localStorage.setItem('history', JSON.stringify([...loadHistory(), ...made]));
  } catch {
    $('error').textContent = 'Key ត្រឹមត្រូវ ប៉ុន្តែមិនអាចរក្សាទុកប្រវត្តិបានទេ។';
  }
  showHistory();
}

function csv(rows) {
  // ="..." ធ្វើឱ្យ Excel ទុកលេខ 0 ខាងមុខ និង @ ជាអក្សរ
  const asText = value => value ? `="${value}"` : '';
  const cell = value => /[",\r\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
  const table = [['លេខរៀង', 'Machine ID', 'License Key', 'កាលបរិច្ឆេទបង្កើត', 'Gmail', 'Phone', 'Telegram'],
    ...rows.map((r, i) => [String(i + 1), r.hwid, r.key, readable(new Date(r.at)), r.gmail, asText(r.phone), asText(r.telegram)])];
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
  $('customers').value = $('search').value = '';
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
  try { $('customers').value = await navigator.clipboard.readText(); } catch { $('customers').focus(); }
};
$('clear').onclick = () => {
  $('customers').value = $('error').textContent = '';
  $('output').replaceChildren();
};
$('generate').onclick = async () => {
  $('generate').disabled = true;
  try { await generate(); } catch (error) { $('error').textContent = `បង្កើតមិនបាន៖ ${error.message || error.name}`; }
  $('generate').disabled = false;
};
$('search').oninput = showHistory;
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
render();
