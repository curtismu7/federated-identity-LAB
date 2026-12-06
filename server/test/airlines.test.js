// The shared airline brand (server/src/brand/airlineBrand.js, a fictional airline) is the default story. A fresh run, with no vertical named, is the airline run, and no word of the
// older packs' brands or finance wording appears anywhere in it. The finance, health and retail packs still work when asked for by name.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AIRLINE, findRetiredNames } from '../src/brand/airlineBrand.js';
import { VERTICALS, DEFAULT_VERTICAL, DEFAULT_CAST, verticalFrom, loadCast } from '../src/cast.js';
import { buildStory } from '../src/story.js';
import { DIAGRAM_NAMES, buildDiagram } from '../src/diagramData.js';
import { MOCK_TABLE } from '../src/mockTable.js';
import { withServer, get, json, W } from './helpers.js';

// Retired and other-brand names, plus the finance words the old default carried. Matched case-insensitively over the rendered text.
const RETIRED = ['Fabrikam', 'Northwind', 'Contoso', 'Harbor', 'Vellum', 'Meridian Air', 'Skyline', 'Mallory', 'ledger', 'reconcile', 'treasury', 'payments', 'maya.chen', 'omar.reyes', 'agent-runner', 'batch-worker', 'banking'];
const leaks = (text) => RETIRED.filter((w) => text.toLowerCase().includes(w.toLowerCase()));

test('the default vertical is airlines and a fresh run is the shared airline brand', () => {
  assert.equal(DEFAULT_VERTICAL, 'airlines'); assert.equal(DEFAULT_CAST.castBrand, AIRLINE.name); assert.equal(DEFAULT_CAST.castHost, AIRLINE.host);
  assert.equal(verticalFrom(undefined), 'airlines'); assert.equal(loadCast('/nonexistent').castBrand, AIRLINE.name);
  assert.equal(Object.keys(VERTICALS)[0], 'airlines', 'the airline pack is first in the picker');
  assert.equal(JSON.parse(fs.readFileSync(new URL('../../customer.config.example.json', import.meta.url), 'utf8')).cast.brand, AIRLINE.name);
});

test('the airline story, diagrams, Mock table and talk track carry none of the retired names or finance wording', () => {
  const cast = VERTICALS.airlines;
  assert.deepEqual(leaks(JSON.stringify(buildStory(cast, 'airlines'))), []);
  for (const n of DIAGRAM_NAMES) assert.deepEqual(leaks(JSON.stringify(buildDiagram(cast, n))), [], n);
  assert.deepEqual(leaks(JSON.stringify(MOCK_TABLE.verticals.airlines)), []);
  assert.deepEqual(leaks(fs.readFileSync(new URL('../../docs/talk-track.md', import.meta.url), 'utf8')), []);
  assert.deepEqual(leaks(fs.readFileSync(new URL('../../customer.config.example.json', import.meta.url), 'utf8')), []);
  assert.ok(JSON.stringify(MOCK_TABLE.verticals.airlines).includes(AIRLINE.name));
});

test('over HTTP with no vertical named, the story, the Mock state of every scenario and the Live state are the airline run', async () => {
  await withServer(async (url) => {
    const story = await json(await get(url, '/api/story'));
    assert.equal(story.vertical, 'airlines'); assert.equal(story.cast.castBrand, AIRLINE.name); assert.equal(story.verticals[0], 'airlines');
    assert.deepEqual(leaks(JSON.stringify(story)), []);
    for (const sc of story.scenarios) {
      const t = await (await get(url, `/api/state?mode=mock&scenario=${sc.id}`)).text();
      assert.deepEqual(leaks(t), [], sc.id); assert.ok(!/Fabrikam/.test(t), sc.id);
      const o = await (await get(url, `/api/run-observability?scenario=${sc.id}`)).text();
      assert.deepEqual(leaks(o), [], `${sc.id} run observability`);
    }
    assert.deepEqual(leaks(await (await get(url, '/api/state?mode=live', W('w-airline'))).text()), []);
    assert.equal((await json(await get(url, '/api/story?vertical=no-such-pack'))).vertical, 'airlines', 'an unknown vertical falls back to the airline default');
  });
});

test('the intro on the default page names the customer; each other pack names its own brand', async () => {
  await withServer(async (url) => {
    const intro = async (q = '') => (await json(await get(url, `/api/story${q}`))).intro;
    assert.ok((await intro()).includes(`The agents in this run belong to ${AIRLINE.name}, a fictional company.`));
    for (const [v, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
      const t = await intro(`?vertical=${v}`);
      assert.ok(t.includes(`belong to ${brand},`), v); assert.ok(!t.includes(AIRLINE.shortName), v);
    }
  });
});

test('a saved vertical of finance, health or retail still renders its own brand', async () => {
  await withServer(async (url) => {
    for (const [v, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
      const s = await json(await get(url, `/api/story?vertical=${v}`));
      assert.equal(s.vertical, v); assert.equal(s.cast.castBrand, brand);
      assert.ok(!JSON.stringify(s).includes(AIRLINE.shortName), `${v} carries no airline wording`);
    }
  });
});

// Retired airline names (shared list in the brand file): none in the rendered airline run, its generated files or its docs.
test('findRetiredNames: the rendered airline run, the generated files and the example config name no retired airline', async () => {
  const cast = VERTICALS.airlines;
  const read = (rel) => fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
  assert.deepEqual(findRetiredNames(JSON.stringify(buildStory(cast, 'airlines'))), []);
  for (const n of DIAGRAM_NAMES) assert.deepEqual(findRetiredNames(JSON.stringify(buildDiagram(cast, n))), [], n);
  assert.deepEqual(findRetiredNames(JSON.stringify(MOCK_TABLE)), [], 'mockTable.json');
  for (const rel of ['../../docs/talk-track.md', '../../content-pack.json', '../../customer.config.example.json', '../../README.md', '../../CLAUDE.md']) assert.deepEqual(findRetiredNames(read(rel)), [], rel);
  await withServer(async (url) => {
    const story = await (await get(url, '/api/story')).text();
    assert.deepEqual(findRetiredNames(story), [], '/api/story');
    for (const sc of JSON.parse(story).scenarios) {
      assert.deepEqual(findRetiredNames(await (await get(url, `/api/state?mode=mock&scenario=${sc.id}`)).text()), [], sc.id);
      assert.deepEqual(findRetiredNames(await (await get(url, `/api/run-observability?scenario=${sc.id}`)).text()), [], `${sc.id} run observability`);
    }
    assert.deepEqual(findRetiredNames(await (await get(url, '/api/state?mode=live', W('w-airline'))).text()), [], 'live state');
  });
});

test("a colleague's customer.config.json brand override still wins (their override), and an unknown vertical falls back to the airline brand", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fid-brand-'));
  try {
    const file = path.join(dir, 'customer.config.json');
    fs.writeFileSync(file, JSON.stringify({ cast: { brand: 'Example Override Air' } }));
    assert.equal(loadCast(file).castBrand, 'Example Override Air');
    assert.equal(loadCast(file, 'no-such-pack').castBrand, 'Example Override Air');
    assert.equal(loadCast(undefined, 'no-such-pack').castBrand, AIRLINE.name);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
