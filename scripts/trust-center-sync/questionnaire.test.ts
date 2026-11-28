import { buildQuestionnaire, parseQuestionnaireKnowledge } from './questionnaire';
import type { PublishableResponse } from './types';

const response: PublishableResponse = {
  status: 'OK',
  generatedAt: '2026-10-16T00:00:00.000Z',
  maxAgeHours: 24,
  requirements: [
    { requirement: '2.1', title: 'CloudTrail enabled', section: '3. Logging', status: 'FAIL' },
    { requirement: '1.5', title: 'Root has MFA', section: '1. Identity', status: 'PASS' },
  ],
  mappedFrameworks: [
    {
      framework: 'SOC2',
      requirement: 'CC9.1',
      title: 'Availability is protected',
      section: 'Availability',
      status: 'PASS',
    },
  ],
};

describe('buildQuestionnaire', () => {
  it('maps statuses to answers and sorts requirements numerically', () => {
    const questionnaire = buildQuestionnaire(response, new Date('2026-10-16T12:00:00.000Z'));
    expect(questionnaire.generatedAt).toBe('2026-10-16T12:00:00.000Z');
    expect(questionnaire.maxAgeHours).toBe(24);
    expect(questionnaire.recordGeneratedAt).toBe('2026-10-16T00:00:00.000Z');
    expect(questionnaire.frameworks.map((f) => f.id)).toEqual(['CIS_AWS_FOUNDATIONS', 'SOC2']);

    const cis = questionnaire.frameworks[0];
    expect(cis.requirements.map((r) => r.id)).toEqual(['1.5', '2.1']);
    expect(cis.requirements[0]).toMatchObject({ answer: 'implemented' });
    expect(cis.requirements[1]).toMatchObject({ answer: 'partial' });

    const soc2 = questionnaire.frameworks[1];
    expect(soc2.requirements).toEqual([
      {
        id: 'CC9.1',
        title: 'Availability is protected',
        section: 'Availability',
        answer: 'implemented',
      },
    ]);
  });

  it('omits frameworks with nothing published', () => {
    const questionnaire = buildQuestionnaire({
      status: 'OK',
      generatedAt: null,
      requirements: [],
      mappedFrameworks: [],
    });
    expect(questionnaire.frameworks).toEqual([]);
    expect(questionnaire.maxAgeHours).toBeUndefined();
  });

  it('rejects identifiers that must never reach the answer sheet', () => {
    expect(() =>
      buildQuestionnaire({
        status: 'OK',
        generatedAt: null,
        requirements: [
          { requirement: '1.1', title: 'Account 111122223333', section: '1', status: 'PASS' },
        ],
      })
    ).toThrow('forbidden value');
  });
});

describe('parseQuestionnaireKnowledge', () => {
  const entry = {
    id: 'root-mfa',
    question: 'Is MFA enforced on the root user?',
    answer: 'Yes, root MFA is verified continuously.',
    supports: ['CIS_AWS_FOUNDATIONS:1.5'],
  };

  it('parses an entry and canonicalizes citations', () => {
    expect(parseQuestionnaireKnowledge({ answers: [entry] })).toEqual([
      { ...entry, supports: ['CIS_AWS_FOUNDATIONS:1.5'] },
    ]);
  });

  it.each([
    [null, 'must be a JSON object'],
    [{}, 'answers must be an array'],
    [{ answers: 'nope' }, 'answers must be an array'],
    [{ answers: [{}] }, 'id must match'],
    [{ answers: [{ ...entry, id: 'Bad Id' }] }, 'id must match'],
    [{ answers: [entry, entry] }, 'duplicated'],
    [{ answers: [{ ...entry, question: '' }] }, 'question must be'],
    [{ answers: [{ ...entry, answer: 'x'.repeat(2_001) }] }, 'answer must be'],
    [{ answers: [{ ...entry, supports: [] }] }, 'supports must be 1-10'],
    [{ answers: [{ ...entry, supports: ['NOPE:1.1'] }] }, 'must cite a published framework'],
    [
      { answers: [{ ...entry, supports: ['CIS_AWS_FOUNDATIONS:'] }] },
      'must cite a published framework',
    ],
  ])('rejects %j', (raw, message) => {
    expect(() => parseQuestionnaireKnowledge(raw)).toThrow(message);
  });
});

describe('buildQuestionnaire knowledge answers', () => {
  const withMapped: PublishableResponse = {
    status: 'OK',
    generatedAt: '2026-10-16T00:00:00.000Z',
    requirements: [
      { requirement: '1.5', title: 'Root has MFA', section: '1. Identity', status: 'PASS' },
      { requirement: '2.1', title: 'CloudTrail enabled', section: '2. Logging', status: 'FAIL' },
    ],
    mappedFrameworks: [
      {
        framework: 'SOC2',
        requirement: 'CC9.1',
        title: 'Availability is protected',
        section: 'Availability',
        status: 'PASS',
      },
    ],
  };

  it('publishes answers whose cited requirements are all implemented, sorted', () => {
    const questionnaire = buildQuestionnaire(withMapped, new Date('2026-10-16T12:00:00.000Z'), [
      {
        id: 'availability',
        question: 'Is availability protected?',
        answer: 'Yes, per the mapped SOC 2 availability requirement.',
        supports: ['SOC2:CC9.1', 'CIS_AWS_FOUNDATIONS:1.5'],
      },
    ]);

    expect(questionnaire.answers).toEqual([
      {
        id: 'availability',
        question: 'Is availability protected?',
        answer: 'Yes, per the mapped SOC 2 availability requirement.',
        supports: ['CIS_AWS_FOUNDATIONS:1.5', 'SOC2:CC9.1'],
      },
    ]);
  });

  it('withholds partial and unpublishable citations without their answer text', () => {
    const questionnaire = buildQuestionnaire(withMapped, undefined, [
      {
        id: 'partial-claim',
        question: 'Is CloudTrail enabled?',
        answer: 'This text must never publish.',
        supports: ['CIS_AWS_FOUNDATIONS:2.1'],
      },
      {
        id: 'unpublished-claim',
        question: 'Is everything patched?',
        answer: 'Nor this one.',
        supports: ['SOC2:CC7.1'],
      },
    ]);

    expect(questionnaire.answers).toEqual([
      {
        id: 'partial-claim',
        question: 'Is CloudTrail enabled?',
        withheld: true,
        reason: 'supporting requirement is partial: CIS_AWS_FOUNDATIONS:2.1',
      },
      {
        id: 'unpublished-claim',
        question: 'Is everything patched?',
        withheld: true,
        reason: 'supporting requirement is not published: SOC2:CC7.1',
      },
    ]);
    expect(JSON.stringify(questionnaire)).not.toContain('must never publish');
    expect(JSON.stringify(questionnaire)).not.toContain('Nor this one');
  });

  it('omits answers entirely without a knowledge file', () => {
    expect(buildQuestionnaire(withMapped).answers).toBeUndefined();
  });

  it('still trips the identifier sanitizer on a published answer', () => {
    expect(() =>
      buildQuestionnaire(withMapped, undefined, [
        {
          id: 'leaky',
          question: 'Which account?',
          answer: 'Account 111122223333 is covered.',
          supports: ['CIS_AWS_FOUNDATIONS:1.5'],
        },
      ])
    ).toThrow('forbidden value');
  });
});
