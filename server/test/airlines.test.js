// AirGuard Airlines (a fictional airline) is the default story. A fresh run, with no vertical named, is the airline run, and no word of the
// older packs' brands or finance wording appears anywhere in it. The finance, health and retail packs still work when asked for by name.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { VERTICALS, DEFAULT_VERTICAL, DEFAULT_CAST, verticalFrom, loadCast } from '../src/cast.js';
import { buildStory } from '../src/story.js';
import { DIAGRAM_NAMES, buildDiagram } from '../src/diagramData.js';
import { MOCK_TABLE } from '../src/mockTable.js';
import { withServer, get, json, W } from './helpers.js';

// Retired and other-brand names, plus the finance words the old default carried. Matched case-insensitively over the rendered text.
const RETIRED = ['Fabrikam', 'Northwind', 'Contoso', 'Harbor', 'Vellum', 'Meridian Air', 'Skyline', 'Mallory', 'ledger', 'reconcile', 'treasury', 'payments', 'maya.chen', 'omar.reyes', 'agent-runner', 'batch-worker', 'banking'];
const leaks = (text) => RETIRED.filter((w) => text.toLowerCase().includes(w.toLowerCase()));

test('the default vertical is airlines and a fresh run is AirGuard Airlines', () => {
  assert.equal(DEFAULT_VERTICAL, 'airlines'); assert.equal(DEFAULT_CAST.castBrand, 'AirGuard Airlines'); assert.equal(DEFAULT_CAST.castHost, 'airguard');
  assert.equal(verticalFrom(undefined), 'airlines'); assert.equal(loadCast('/nonexistent').castBrand, 'AirGuard Airlines');
  assert.equal(Object.keys(VERTICALS)[0], 'airlines', 'the airline pack is first in the picker');
  assert.equal(JSON.parse(fs.readFileSync(new URL('../../customer.config.example.json', import.meta.url), 'utf8')).cast.brand, 'AirGuard Airlines');
});

test('the airline story, diagrams, Mock table and talk track carry none of the retired names or finance wording', () => {
  const cast = VERTICALS.airlines;
  assert.deepEqual(leaks(JSON.stringify(buildStory(cast, 'airlines'))), []);
  for (const n of DIAGRAM_NAMES) assert.deepEqual(leaks(JSON.stringify(buildDiagram(cast, n))), [], n);
  assert.deepEqual(leaks(JSON.stringify(MOCK_TABLE.verticals.airlines)), []);
  assert.deepEqual(leaks(fs.readFileSync(new URL('../../docs/talk-track.md', import.meta.url), 'utf8')), []);
  assert.deepEqual(leaks(fs.readFileSync(new URL('../../customer.config.example.json', import.meta.url), 'utf8')), []);
  assert.ok(JSON.stringify(MOCK_TABLE.verticals.airlines).includes('AirGuard Airlines'));
});

test('over HTTP with no vertical named, the story, the Mock state of every scenario and the Live state are the airline run', async () => {
  await withServer(async (url) => {
    const story = await json(await get(url, '/api/story'));
    assert.equal(story.vertical, 'airlines'); assert.equal(story.cast.castBrand, 'AirGuard Airlines'); assert.equal(story.verticals[0], 'airlines');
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
    assert.match(await intro(), /The agents in this run belong to AirGuard Airlines, a fictional company\./);
    for (const [v, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
      const t = await intro(`?vertical=${v}`);
      assert.ok(t.includes(`belong to ${brand},`), v); assert.ok(!t.includes('AirGuard'), v);
    }
  });
});

test('a saved vertical of finance, health or retail still renders its own brand', async () => {
  await withServer(async (url) => {
    for (const [v, brand] of [['finance', 'Fabrikam Bank'], ['health', 'Contoso Health'], ['retail', 'Northwind Retail']]) {
      const s = await json(await get(url, `/api/story?vertical=${v}`));
      assert.equal(s.vertical, v); assert.equal(s.cast.castBrand, brand);
      assert.ok(!JSON.stringify(s).includes('AirGuard'), `${v} carries no airline wording`);
    }
  });
});
