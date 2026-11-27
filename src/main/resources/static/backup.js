import {deriveKeys, decryptEntry, encryptEntry, ITERATIONS, normalizeEmail, unb64} from './lib/crypto.js';
import {trustedOrigin} from './lib/origin.js';

const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

export function parseBackup(text) {
  let backup;
  try { backup = JSON.parse(text); }
  catch { throw new Error('Не удалось прочитать JSON-файл копии.'); }
  if (backup?.format !== 'guard-v1' || backup.iterations !== ITERATIONS) {
    throw new Error('Неподдерживаемый формат или параметры шифрования копии.');
  }
  if (typeof backup.email !== 'string' || backup.email.length > 254 || !backup.email.includes('@') ||
      typeof backup.salt !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(backup.salt) ||
      !Array.isArray(backup.entries)) throw new Error('Повреждены данные копии.');
  const ids = new Set();
  for (const entry of backup.entries) {
    if (!entry || typeof entry.id !== 'string' || !UUID.test(entry.id) || ids.has(entry.id.toLowerCase()) ||
        typeof entry.iv !== 'string' || !/^[A-Za-z0-9+/]{16}$/.test(entry.iv) ||
        typeof entry.ciphertext !== 'string' || !BASE64.test(entry.ciphertext) ||
        entry.ciphertext.length < 24 || entry.ciphertext.length > 45000 || entry.ciphertext.length % 4 !== 0 ||
        unb64(entry.ciphertext).length < 16) throw new Error('Повреждена зашифрованная запись в копии.');
    ids.add(entry.id.toLowerCase());
  }
  return backup;
}

function entryValue(entry) {
  for (const [field, max] of [['title',100], ['origin',2048], ['login',1000], ['password',1000], ['notes',4000]]) {
    const value = field === 'notes' ? (entry[field] ?? '') : entry[field];
    if (typeof value !== 'string' || value.length > max || (field !== 'notes' && !value.length)) {
      throw new Error('Неверный формат расшифрованной записи.');
    }
  }
  if (entry.generatedAlphabet !== undefined && !['digits','lowercase','alphanumeric','ascii'].includes(entry.generatedAlphabet)) {
    throw new Error('Неверный алфавит в расшифрованной записи.');
  }
  return {title:entry.title, origin:trustedOrigin(entry.origin), login:entry.login, password:entry.password,
    notes:entry.notes ?? '', ...(entry.generatedAlphabet ? {generatedAlphabet:entry.generatedAlphabet} : {})};
}

export async function prepareBackupImport(backup, master, secret, target) {
  if (!backup.entries.length) return [];
  const sourceEmail = normalizeEmail(backup.email);
  const {key:sourceKey} = await deriveKeys(master, secret.trim(), backup.salt, sourceEmail);
  const decrypted = [];
  // Authenticate and validate the entire archive before preparing any server writes.
  for (const encrypted of backup.entries) {
    let entry;
    try { entry = await decryptEntry(sourceKey, sourceEmail, encrypted); }
    catch { throw new Error('Копия не расшифрована. Проверьте мастер-пароль и секретный ключ исходного хранилища. Файл также мог быть повреждён.'); }
    decrypted.push(entryValue(entry));
  }
  const knownValues = new Set(target.entries.map(entry => JSON.stringify(entryValue(entry))));
  const knownIds = new Set(target.entries.map(entry => entry.id));
  const pending = [];
  for (let index = 0; index < decrypted.length; index++) {
    const value = decrypted[index];
    const signature = JSON.stringify(value);
    if (knownValues.has(signature)) continue;
    const source = backup.entries[index];
    // Bind retry IDs to the encrypted snapshot and destination. Passwords never enter this hash.
    const identity = JSON.stringify(['guard:import:v1', target.email, target.salt,
      sourceEmail, backup.salt, source.id, source.iv, source.ciphertext]);
    const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(identity)));
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = [...bytes.slice(0,16)].map(byte => byte.toString(16).padStart(2,'0')).join('');
    const id = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
    if (knownIds.has(id)) continue;
    const encrypted = await encryptEntry(target.key, target.email, id, value);
    if (encrypted.ciphertext.length > 45000) throw new Error('Размер восстановленной записи превышает допустимый размер записи хранилища.');
    pending.push({id, ...encrypted});
    knownValues.add(signature);
  }
  return pending;
}
