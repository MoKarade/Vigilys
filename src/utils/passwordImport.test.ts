import test from 'node:test';
import assert from 'node:assert/strict';
import { auditPasswordManagerCsv, parseCsvRows } from './passwordImport';

test('parseCsvRows handles quoted fields, commas, and CRLF', () => {
  const csv = 'name,url,username,password\r\n"Ma Banque, FR",https://banque.fr,moi@exemple.fr,"P@ss,123!"\r\n';
  const rows = parseCsvRows(csv);
  assert.equal(rows.length, 2);
  assert.equal(rows[1][0], 'Ma Banque, FR');
  assert.equal(rows[1][3], 'P@ss,123!');
});

test('auditPasswordManagerCsv audits Google Passwords CSV with zero raw password retention', async () => {
  const sampleGoogleCsv = [
    'name,url,username,password,note',
    'GitHub,https://github.com,dev@exemple.fr,azerty123,',
    'Notion,https://notion.so,dev@exemple.fr,azerty123,',
    'Proton,https://proton.me,dev@exemple.fr,V9#kL2!mP8@qR4$tX7,',
    '=EvilSheet,https://sheet.example,user@exemple.fr,SuperF0rt!Key#2026,',
  ].join('\n');

  const summary = await auditPasswordManagerCsv(sampleGoogleCsv, { checkHibp: false });

  assert.equal(summary.source, 'Google Passwords');
  assert.equal(summary.importedCount, 4);
  assert.equal(summary.weakCount, 2);
  assert.equal(summary.reusedCount, 2);

  // Verify formula injection sanitized
  assert.equal(summary.services[3].name, 'EvilSheet');

  // Verify reuse detection accuracy
  const github = summary.services.find((s) => s.name === 'GitHub')!;
  const proton = summary.services.find((s) => s.name === 'Proton')!;
  assert.equal(github.passwordReused, true);
  assert.equal(github.passwordStrength, 'weak');
  assert.equal(proton.passwordReused, false);
  assert.equal(proton.passwordStrength, 'strong');

  // CRITICAL ZERO-KNOWLEDGE CHECK: No raw password string appears anywhere in serialized result
  const serialized = JSON.stringify(summary);
  assert.equal(serialized.includes('azerty123'), false);
  assert.equal(serialized.includes('V9#kL2!mP8@qR4$tX7'), false);
  assert.equal(serialized.includes('SuperF0rt!Key#2026'), false);
});

test('auditPasswordManagerCsv detects Bitwarden format and rejects invalid CSV', async () => {
  const bwCsv = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password',
    ',,login,Cloudflare,,,,https://dash.cloudflare.com,ops@exemple.fr,K8$mN2!qW9@zX4#pL1',
  ].join('\n');

  const res = await auditPasswordManagerCsv(bwCsv, { checkHibp: false });
  assert.equal(res.source, 'Bitwarden');
  assert.equal(res.importedCount, 1);
  assert.equal(res.services[0].name, 'Cloudflare');
  assert.equal(res.services[0].passwordStrength, 'strong');

  await assert.rejects(() => auditPasswordManagerCsv('col1,col2\nval1,val2'));
});
