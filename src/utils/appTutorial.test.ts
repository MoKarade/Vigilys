import test from 'node:test';
import assert from 'node:assert/strict';
import {
  APP_TUTORIAL_STEPS,
  getTutorialProgressPercent,
  getTutorialStep,
} from './appTutorial';

test('APP_TUTORIAL_STEPS provides 4 concise visual-first steps with ultra-short copy', () => {
  assert.equal(APP_TUTORIAL_STEPS.length, 4);
  APP_TUTORIAL_STEPS.forEach((step, idx) => {
    assert.equal(step.stepNumber, idx + 1);
    assert.ok(step.captionFr.length <= 95, 'caption should stay ultra-short and scannable');
    assert.equal(step.highlightsFr.length, 3);
    assert.equal(/6 pays|relais/i.test(`${step.titleFr} ${step.captionFr}`), false);
  });

  const sections = new Set(APP_TUTORIAL_STEPS.map((s) => s.targetSection));
  assert.ok(sections.has('overview'));
  assert.ok(sections.has('connect'));
  assert.ok(sections.has('tools'));
});

test('getTutorialStep clamps indices cleanly', () => {
  assert.equal(getTutorialStep(-2).stepNumber, 1);
  assert.equal(getTutorialStep(0).stepNumber, 1);
  assert.equal(getTutorialStep(99).stepNumber, 4);
});

test('getTutorialProgressPercent scales cleanly across 4 steps', () => {
  assert.equal(getTutorialProgressPercent(0), 25);
  assert.equal(getTutorialProgressPercent(1), 50);
  assert.equal(getTutorialProgressPercent(3), 100);
});
