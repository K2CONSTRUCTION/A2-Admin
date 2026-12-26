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

const FIELDS = [
  ['id', 'Machine ID (ឬ RESET-...)', { autocapitalize: 'characters' }],
  ['gmail', 'Gmail', { inputmode: 'email', placeholder: 'example@gmail.com' }],
  ['phone', 'Phone', { type: 'tel', placeholder: '012345678' }],
  ['telegram', 'Telegram', { placeholder: '@username' }],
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

function card(heading, customer, code, warning) {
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
  $('history').replaceChildren(...rows.slice(0, 50).map(r => card(readable(new Date(r.at)), details(r), r.key)));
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
  if (old.length && !confirm(`គ្មាន Phone និង Telegram សម្រាប់៖\n${old.map(c => c.hwid).join('\n')}\n\nនេះនឹងបង្កើត Key ជំនាន់ចាស់ ដែលប្រើបានយូរបំផុតត្រឹម ${OLD_KEY_LAST_DAY}។ បន្តទេ?`)) return;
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
  const made = [];
  for (const c of customers) made.push({ ...c, key: await makeKey(sign, c.hwid, stamp(end), c.gmail, c.phone, c.telegram), at: now.getTime() });
  const limit = `${$('period').selectedOptions[0].text}${$('period').value === '876000' ? '' : ` (ដល់ ${two(end.getDate())}-${two(end.getMonth() + 1)}-${end.getFullYear()} ម៉ោង ${two(end.getHours())}:00)`}`;
  for (const r of made) $('output').append(card(`សុពលភាព៖ ${limit}`, details(r), r.key,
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
