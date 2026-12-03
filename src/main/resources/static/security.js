import {ITERATIONS, deriveKeys, encryptEntry, generatePassword, passwordEntropy, randomSalt} from './lib/crypto.js';

const $ = id => document.getElementById(id);
const dialog = $('security-dialog');
const navigation = [...dialog.querySelectorAll('[data-security-section]')];
const demoMaster = 'Guard demo passphrase';
const demoEmail = 'demo@example.invalid';
const demoSecret = '00'.repeat(32);
const number = new Intl.NumberFormat('ru-RU');
const decimal = new Intl.NumberFormat('ru-RU', {minimumFractionDigits:2, maximumFractionDigits:2});
const scientific = new Intl.NumberFormat('ru-RU', {notation:'scientific', maximumFractionDigits:2});
let activeInspection = null;

export const formatBits = bits => decimal.format(bits);

export function showEntropyOnMeter(meter, bits) {
  meter.value = Math.min(bits, meter.max);
  meter.setAttribute('aria-valuetext', `${formatBits(bits)} бит`);
}

function showSection(name) {
  for (const button of navigation) {
    const active = button.dataset.securitySection === name;
    button.className = active ? 'selected' : 'secondary';
    button.setAttribute('aria-pressed', String(active));
    $(button.getAttribute('aria-controls')).hidden = !active;
  }
  if (name === 'generation' && $('demo-generation-result').hidden) generateExample();
}

function clearInspection() {
  activeInspection = null;
  $('storage-record').hidden = true;
  $('storage-record-result').hidden = true;
  $('storage-query').hidden = true;
  $('storage-query').open = false;
  $('storage-record-status').textContent = '';
  $('storage-request').textContent = $('storage-response').textContent = $('storage-sql').textContent = '';
  $('storage-demo').hidden = false;
}

function open(name, accountSalt) {
  clearInspection();
  $('own-salt-value').textContent = accountSalt;
  $('own-salt').hidden = !accountSalt;
  showSection(name);
  if (!dialog.open) dialog.showModal();
}

export function openSecurityDemo(accountSalt) {
  open('generation', accountSalt);
}

export function closeSecurityDemo() {
  clearInspection();
  $('own-salt-value').textContent = '';
  $('own-salt').hidden = true;
  dialog.close();
}

export async function inspectStoredEntry(accountSalt, savedRequest, readEntry) {
  open('storage', accountSalt);
  const inspection = {};
  activeInspection = inspection;
  $('storage-demo').hidden = true;
  $('storage-record').hidden = false;
  $('storage-record-status').textContent = 'Читаем зашифрованную запись с сервера…';
  try {
    const entry = await readEntry();
    if (activeInspection !== inspection || !dialog.open) return;
    if (!entry) throw new Error('Запись больше недоступна.');
    const {id, iv, ciphertext, revision} = entry;
    $('storage-response').textContent = JSON.stringify({id, iv, ciphertext, revision}, null, 2);
    $('storage-request').textContent = savedRequest ? JSON.stringify(savedRequest, null, 2) : '';
    $('storage-request').hidden = !savedRequest;
    $('storage-no-request').hidden = Boolean(savedRequest);
    const matches = savedRequest && savedRequest.iv === iv && savedRequest.ciphertext === ciphertext;
    $('storage-record-status').textContent = matches ? 'IV и шифротекст в запросе и БД совпадают.' : 'Сервер прочитал текущую версию записи из vault_entry.';
    $('storage-sql').textContent = `SELECT id, iv, ciphertext, revision\nFROM vault_entry\nWHERE id = '${id}';`;
    $('storage-record-result').hidden = $('storage-query').hidden = false;
  } catch (error) {
    if (activeInspection === inspection && dialog.open) $('storage-record-status').textContent = error.message;
  }
}

function generateExample() {
  const alphabet = $('demo-alphabet').value;
  try {
    const password = generatePassword($('demo-length').valueAsNumber, [], alphabet);
    const {length, alphabetSize, bits} = passwordEntropy(password, alphabet);
    const possibilities = alphabetSize ** length;
    const space = possibilities < 1e9 ? number.format(possibilities) : scientific.format(possibilities);
    $('demo-password').textContent = password;
    $('demo-entropy').textContent = `${length} × log₂ ${alphabetSize} = ${formatBits(bits)} бит`;
    $('demo-password-space').textContent = `${alphabetSize}^${length} комбинаций (${space}) при равномерном выборе символов.`;
    $('demo-selected-bits').textContent = `${formatBits(bits)} бит`;
    showEntropyOnMeter($('demo-password-meter'), bits);
    $('demo-generation-result').hidden = false;
    $('demo-generation-error').hidden = true;
  } catch (error) {
    $('demo-generation-error').textContent = error.message;
    $('demo-generation-error').hidden = false;
  }
}

async function demonstrateSalt() {
  const button = $('run-salt-demo');
  const status = $('demo-salt-status');
  button.disabled = true;
  $('demo-salt-result').hidden = true;
  status.textContent = 'Вычисляем два результата с разными солями…';
  try {
    const salts = [randomSalt(), randomSalt()];
    const results = await Promise.all(salts.map(salt => deriveKeys(demoMaster, demoSecret, salt, demoEmail)));
    for (const [index, label] of ['a', 'b'].entries()) {
      $('demo-salt-' + label).textContent = salts[index];
      $('demo-derived-' + label).textContent = `${results[index].authKey.slice(0, 16)}…`;
    }
    $('demo-salt-result').hidden = false;
    status.textContent = results[0].authKey === results[1].authKey ? 'Результаты совпали. Повторите опыт.' : 'Результаты отличаются. Соль изменила производное значение.';
  } catch (error) {
    status.textContent = `Не удалось выполнить опыт. ${error.message}`;
  } finally {
    button.disabled = false;
  }
}

async function demonstrateStorage() {
  const button = $('run-storage-demo');
  const status = $('demo-storage-status');
  button.disabled = true;
  $('demo-storage-result').hidden = true;
  status.textContent = 'Шифруем тестовую запись…';
  try {
    const value = {title:'Тестовая запись', origin:'https://example.invalid', login:'demo', password:'Demo-only-123!'};
    const key = await crypto.subtle.generateKey({name:'AES-GCM', length:256}, false, ['encrypt']);
    const encrypted = await encryptEntry(key, demoEmail, crypto.randomUUID(), value);
    $('demo-plaintext').textContent = JSON.stringify(value, null, 2);
    $('demo-payload').textContent = JSON.stringify({...encrypted, revision:0}, null, 2);
    $('demo-storage-result').hidden = false;
    status.textContent = 'Пример зашифрован в браузере.';
  } catch (error) {
    status.textContent = `Не удалось зашифровать пример. ${error.message}`;
  } finally {
    button.disabled = false;
  }
}

const referenceBits = passwordEntropy('000000', 'digits').bits;
showEntropyOnMeter($('demo-reference-meter'), referenceBits);
$('demo-reference-bits').textContent = `${formatBits(referenceBits)} бит`;
$('demo-master').textContent = demoMaster;
$('demo-kdf-rounds').textContent = number.format(ITERATIONS);
for (const button of navigation) button.onclick = () => showSection(button.dataset.securitySection);
$('close-security').onclick = closeSecurityDemo;
dialog.addEventListener('cancel', event => { event.preventDefault(); closeSecurityDemo(); });
$('show-storage-demo').onclick = clearInspection;
$('run-salt-demo').onclick = demonstrateSalt;
$('run-storage-demo').onclick = demonstrateStorage;
$('demo-generator').onsubmit = event => { event.preventDefault(); generateExample(); };
