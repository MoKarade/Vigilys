import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  extractDarkWebJsonFromOutput,
  parseDateToSortKey,
  sanitizeCitationUrl,
} from './darkwebParser';

describe('darkwebParser', () => {
  it('sanitizes citation URLs strictly to https/http and strips unsafe protocols', () => {
    assert.equal(sanitizeCitationUrl('https://haveibeenpwned.com/PwnedWebsites'), 'https://haveibeenpwned.com/PwnedWebsites');
    assert.equal(sanitizeCitationUrl('javascript:alert(1)'), undefined);
    assert.equal(sanitizeCitationUrl('data:text/html,boom'), undefined);
    assert.equal(sanitizeCitationUrl('not a url'), undefined);
  });

  it('extracts structured JSON report and sorts mentions newest-first', () => {
    const raw = `
Voici l'analyse approfondie des expositions connues.
\`\`\`json
{
  "executiveSummary": "Deux incidents historiques recensés.",
  "mentions": [
    {
      "date": "2021-04",
      "title": "Fuite Ancienne",
      "sourceName": "Archive Forum",
      "email": "alice@example.com",
      "severity": "medium",
      "channel": "darkweb_forum",
      "exposedData": ["Email", "Nom"],
      "summary": "Ancienne exposition",
      "citationUrl": "https://example.org/breach-2021"
    },
    {
      "date": "2025-02-14",
      "title": "Fuite Récente",
      "sourceName": "Base Compromised",
      "email": "alice@example.com",
      "severity": "critical",
      "channel": "data_breach",
      "exposedData": ["Email", "Mot de passe"],
      "summary": "Exposition récente critique",
      "citationUrl": "javascript:evil()"
    }
  ],
  "citations": [
    { "title": "Source officielle", "url": "https://example.org/advisory" }
  ]
}
\`\`\`
`;
    const report = extractDarkWebJsonFromOutput(raw);
    assert.ok(report);
    assert.equal(report.executiveSummary, 'Deux incidents historiques recensés.');
    assert.equal(report.mentions.length, 2);
    assert.equal(report.mentions[0].title, 'Fuite Récente');
    assert.equal(report.mentions[0].sourceName, 'Base Compromised');
    assert.equal(report.mentions[0].severity, 'critical');
    assert.equal(report.mentions[0].citationUrl, undefined);
    assert.equal(report.mentions[1].title, 'Fuite Ancienne');
    assert.equal(report.mentions[1].citationUrl, 'https://example.org/breach-2021');
    assert.equal(report.citations.length, 2);
  });

  it('parses dates cleanly for chronological sorting', () => {
    assert.ok(parseDateToSortKey('2025-03-01') > parseDateToSortKey('2023-11'));
    assert.ok(parseDateToSortKey('2024') > parseDateToSortKey('2020-01-01'));
    assert.equal(parseDateToSortKey('Inconnue'), 0);
  });
});
