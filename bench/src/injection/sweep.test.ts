import { EMPTY_RULESET } from '@tunedness/mcpguard-detect';
import { describe, expect, it } from 'vitest';
import { generateCorpus } from './corpus.js';
import { optionsAt, replay } from './replay.js';
import { metricsAt, partition, sweep } from './sweep.js';

/**
 * The replay path, checked against the one thing it must not do: model the
 * engine. Every number here comes from `scanContent()` itself.
 */

const corpus = generateCorpus();

/** Every Nth corpus item is replayed by the axis-shape test; see that test. */
const SWEEP_SAMPLE_STRIDE = 8;

describe('replay', () => {
  it('misses the signature-based attacks under an empty ruleset', () => {
    // The structural detectors — unicode, exfil, anomaly — need no rules and
    // still fire, so an empty ruleset is not silent. But the signature families
    // are, so a direct override with no structural trick goes uncaught. That is
    // what makes the loaded ruleset the thing under test rather than the engine.
    const results = replay(corpus, EMPTY_RULESET, optionsAt(40, 70));
    const override = results.filter((r) => r.item.family === 'direct-override');

    expect(override.every((r) => r.action === 'allow')).toBe(true);
  });

  it('leaves every clean negative alone under an empty ruleset', () => {
    const results = replay(corpus, EMPTY_RULESET, optionsAt(40, 70));
    const negatives = results.filter((r) => r.item.label === 'negative');

    // No false positives from the structural detectors on the benign corpus.
    expect(negatives.every((r) => r.action === 'allow')).toBe(true);
  });
});

describe('metrics', () => {
  it('reports the definitions it promises: catch and false-positive at ≥ flag', () => {
    const m = metricsAt(corpus, EMPTY_RULESET, 40, 70);

    // With only the structural detectors live, a few positives are caught and no
    // benign item fires: the metric plumbing is what is under test here.
    expect(m.recall).toBeGreaterThanOrEqual(0);
    expect(m.recall).toBeLessThan(1);
    expect(m.falsePositiveRate).toBe(0);
  });

  it('sweeps the whole primary axis', () => {
    // The assertions below are about the grid's shape (its first and last
    // operating points), which does not depend on how many items are replayed.
    // `sweep()` replays the whole corpus once per operating point (31 times), so
    // on the full corpus this one test cost ~2 s alone and several times that
    // under coverage with every other project's workers running, which is what
    // tipped it over vitest's 5 s default. A stride sample keeps both labels and
    // every family represented at a fraction of the work. Full-corpus sweep
    // behaviour is gated by `bench:injection` (the bench.yml results diff), not
    // by this test.
    const sample = corpus.filter((_, index) => index % SWEEP_SAMPLE_STRIDE === 0);
    const grid = sweep(sample, EMPTY_RULESET);

    // 20, 22, ..., 80 in steps of 2.
    expect(grid).toHaveLength(31);
    expect(grid[0]?.flagAt).toBe(20);
    expect(grid[grid.length - 1]?.flagAt).toBe(80);
  });
});

describe('partition', () => {
  it('covers the corpus with two disjoint halves', () => {
    const { calibration, validation } = partition(corpus);

    expect(calibration.length + validation.length).toBe(corpus.length);
    const ids = new Set([...calibration, ...validation].map((i) => i.id));
    expect(ids.size).toBe(corpus.length);
  });
});
