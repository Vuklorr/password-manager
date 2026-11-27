import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseBackup, prepareBackupImport} from '../src/main/resources/static/backup.js';
import {deriveKeys, encryptEntry, decryptEntry, randomSalt, newSecret} from '../src/main/resources/static/lib/crypto.js';

test('old-format backups restore into a new vault with authenticated decryption and repeatable IDs', async () => {
  const email = 'source@example.com', master = 'original long master passphrase', secret = newSecret(), salt = randomSalt();
  const {key} = await deriveKeys(master, secret, salt, email);
  const value = {title:'Mail', origin:'https://mail.example.com', login:email, password:'Private!Password123', notes:'Сохранённая заметка'};
  const id = crypto.randomUUID();
  const encrypted = {id, revision:8, ...await encryptEntry(key,email,id,value)};
  const backup = parseBackup(JSON.stringify({format:'guard-v1', email, salt, iterations:600000, entries:[encrypted]}));
  const destinationEmail = 'destination@example.com', destinationSalt = randomSalt();
  const destination = await deriveKeys('different long master passphrase',newSecret(),destinationSalt,destinationEmail);
  const target = {email:destinationEmail, salt:destinationSalt, key:destination.key, entries:[]};
  const pending = await prepareBackupImport(backup,master,secret,target);
  assert.equal(pending.length,1);
  assert.notEqual(pending[0].id,id);
  assert.deepEqual(Object.keys(pending[0]).sort(),['ciphertext','id','iv']);
  const restored = await decryptEntry(destination.key,destinationEmail,pending[0]);
  assert.deepEqual(restored,{...value,id:pending[0].id,revision:undefined});
  await assert.rejects(decryptEntry(key,email,pending[0]));
  const retry = await prepareBackupImport(backup,master,secret,target);
  assert.equal(retry[0].id,pending[0].id);
  assert.notEqual(retry[0].iv,pending[0].iv);
  assert.deepEqual(await prepareBackupImport(backup,master,secret,{...target,entries:[restored]}),[]);
  assert.deepEqual(await prepareBackupImport(backup,master,secret,{...target,entries:[{...value,id:crypto.randomUUID()}]}),[]);
  assert.deepEqual(await prepareBackupImport(backup,master,secret,{...target,entries:[{...restored,password:'Changed since import'}]}),[]);
  await assert.rejects(prepareBackupImport(backup,master+'wrong',secret,target),/Копия не расшифрована/);
  await assert.rejects(prepareBackupImport(backup,master,newSecret(),target),/Копия не расшифрована/);
  const tampered = structuredClone(backup);
  const changed = Buffer.from(tampered.entries[0].ciphertext,'base64');
  changed[0] ^= 1;
  tampered.entries[0].ciphertext = changed.toString('base64');
  await assert.rejects(prepareBackupImport(tampered,master,secret,target),/Копия не расшифрована/);
  const invalidId = crypto.randomUUID();
  const invalid = {id:invalidId,...await encryptEntry(key,email,invalidId,{...value,notes:5})};
  await assert.rejects(prepareBackupImport({...backup,entries:[encrypted,invalid]},master,secret,target),/Неверный формат/);
});

test('backup parsing rejects unsupported parameters, malformed records and duplicate IDs', () => {
  const backup = {format:'guard-v1',email:'old@example.com',salt:randomSalt(),iterations:600000,entries:[]};
  assert.deepEqual(parseBackup(JSON.stringify(backup)),backup);
  for (const value of [null,{}, {...backup,format:'unknown'}, {...backup,iterations:1}, {...backup,entries:{}}, {...backup,salt:'bad'}]) {
    assert.throws(() => parseBackup(JSON.stringify(value)));
  }
  assert.throws(() => parseBackup('{'));
  const encrypted = {id:crypto.randomUUID(),iv:Buffer.alloc(12).toString('base64'),ciphertext:Buffer.alloc(32).toString('base64')};
  assert.throws(() => parseBackup(JSON.stringify({...backup,entries:[encrypted,encrypted]})));
  assert.throws(() => parseBackup(JSON.stringify({...backup,entries:[{...encrypted,id:[encrypted.id]}]})));
});
