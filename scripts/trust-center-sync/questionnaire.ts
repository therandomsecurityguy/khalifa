import { CIS_NAME, FRAMEWORK_NAMES, assertSanitizedValue } from './map';
import { MAPPED_PUBLISHED_FRAMEWORKS } from './types';
import type {
  PublishableResponse,
  PublishableStatus,
  Questionnaire,
  QuestionnaireAnswer,
  TrustControlStatus,
} from './types';

const ANSWER: Record<PublishableStatus, TrustControlStatus> = {
  PASS: 'implemented',
  FAIL: 'partial',
  // An excepted failure is partial, not implemented: an answer citing it is
  // withheld until the exception is resolved.
  EXCEPTION: 'partial',
};

// The reviewed knowledge file: question/answer entries whose answers may only
// be published while every requirement they cite is currently implemented and
// publishable. This is the deployment's own wording, validated structurally
// here; whether a claim is backed is decided against the live posture.
export interface QuestionnaireKnowledgeAnswer {
  id: string;
  question: string;
  answer: string;
  supports: string[];
}

const MAX_ANSWERS = 100;
const MAX_QUESTION = 300;
const MAX_ANSWER = 2_000;
const MAX_SUPPORTS = 10;
const ANSWER_ID_PATTERN = /^[a-z0-9][a-z0-9-]{0,63}$/;
const CITATION_FRAMEWORKS = new Set<string>([
  'CIS_AWS_FOUNDATIONS',
  ...MAPPED_PUBLISHED_FRAMEWORKS,
]);
const CITATION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9. -]*$/;

function knowledgeText(value: unknown, max: number, field: string): string {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > max) {
    throw new Error(`questionnaire config answers[].${field} must be 1-${max} characters`);
  }
  return value.trim();
}

export function parseQuestionnaireKnowledge(raw: unknown): QuestionnaireKnowledgeAnswer[] {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('questionnaire config must be a JSON object with an answers array');
  }
  const answers = (raw as Record<string, unknown>).answers;
  if (!Array.isArray(answers) || answers.length > MAX_ANSWERS) {
    throw new Error(
      `questionnaire config answers must be an array of at most ${MAX_ANSWERS} entries`
    );
  }
  const seen = new Set<string>();
  return answers.map((entry, index): QuestionnaireKnowledgeAnswer => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
      throw new Error(`questionnaire config answers[${index}] must be an object`);
    }
    const body = entry as Record<string, unknown>;
    const id = typeof body.id === 'string' ? body.id.trim() : '';
    if (!ANSWER_ID_PATTERN.test(id)) {
      throw new Error(
        `questionnaire config answers[${index}].id must match ^[a-z0-9][a-z0-9-]{0,63}$`
      );
    }
    if (seen.has(id)) {
      throw new Error(`questionnaire config answers[${index}].id is duplicated: ${id}`);
    }
    seen.add(id);
    const question = knowledgeText(body.question, MAX_QUESTION, 'question');
    const answer = knowledgeText(body.answer, MAX_ANSWER, 'answer');
    const supports = body.supports;
    if (!Array.isArray(supports) || supports.length === 0 || supports.length > MAX_SUPPORTS) {
      throw new Error(
        `questionnaire config answers[${index}].supports must be 1-${MAX_SUPPORTS} citations (e.g. "ISO27001:A.8.24")`
      );
    }
    const citations = supports.map((citation, citationIndex): string => {
      if (typeof citation !== 'string') {
        throw new Error(
          `questionnaire config answers[${index}].supports[${citationIndex}] must be a string`
        );
      }
      const trimmed = citation.trim();
      const separator = trimmed.indexOf(':');
      const framework = separator > 0 ? trimmed.slice(0, separator) : '';
      const requirement = separator > 0 ? trimmed.slice(separator + 1) : '';
      if (
        !CITATION_FRAMEWORKS.has(framework) ||
        !requirement ||
        requirement.length > 64 ||
        !CITATION_PATTERN.test(requirement)
      ) {
        throw new Error(
          `questionnaire config answers[${index}].supports[${citationIndex}] must cite a published framework (e.g. "ISO27001:A.8.24"), got: ${trimmed.slice(0, 64)}`
        );
      }
      return `${framework}:${requirement}`;
    });
    return { id, question, answer, supports: [...new Set(citations)] };
  });
}

/**
 * A machine-readable answer sheet built only from publishable requirements:
 * statuses, ids, titles and sections — no evidence, accounts, or resources.
 * It answers security questionnaires with exactly what the page shows, plus
 * the reviewed knowledge-file answers that their cited requirements currently
 * back; an unsupported or partially-backed answer is withheld by id with the
 * reason, and its text never reaches the output.
 */
export function buildQuestionnaire(
  response: PublishableResponse,
  now: Date = new Date(),
  knowledge?: QuestionnaireKnowledgeAnswer[]
): Questionnaire {
  const cis = response.requirements.map((requirement) => ({
    id: requirement.requirement,
    title: requirement.title,
    section: requirement.section,
    answer: ANSWER[requirement.status],
  }));
  const mapped = (response.mappedFrameworks ?? []).map((requirement) => ({
    framework: requirement.framework,
    entry: {
      id: requirement.requirement,
      title: requirement.title,
      section: requirement.section,
      answer: ANSWER[requirement.status],
    },
  }));

  const byRequirement = (
    entries: Array<{ id: string; title: string; section: string; answer: TrustControlStatus }>
  ) => [...entries].sort((a, b) => a.id.localeCompare(b.id, 'en', { numeric: true }));

  const allFrameworks: Questionnaire['frameworks'] = [
    { id: 'CIS_AWS_FOUNDATIONS', name: CIS_NAME, requirements: byRequirement(cis) },
    ...MAPPED_PUBLISHED_FRAMEWORKS.map((framework) => ({
      id: framework,
      name: FRAMEWORK_NAMES[framework],
      requirements: byRequirement(
        mapped.filter((entry) => entry.framework === framework).map((entry) => entry.entry)
      ),
    })),
  ];
  const frameworks = allFrameworks.filter((framework) => framework.requirements.length > 0);

  const questionnaire: Questionnaire = {
    generatedAt: now.toISOString(),
    source: 'khalifa-trust-center-sync',
    note: 'Automated configuration posture only; not a certification. It contains no account or resource identifiers and no supporting data.',
    recordGeneratedAt: response.generatedAt,
    frameworks,
  };
  if (response.maxAgeHours !== undefined) questionnaire.maxAgeHours = response.maxAgeHours;

  if (knowledge !== undefined) {
    // A reviewed answer publishes only while every cited requirement is
    // implemented *and* publishable right now; the first citation that is not
    // decides the withholding reason. The answer text of a withheld entry is
    // deliberately absent from the output.
    const implemented = new Set<string>();
    const partial = new Set<string>();
    for (const requirement of response.requirements) {
      const key = `CIS_AWS_FOUNDATIONS:${requirement.requirement}`;
      (requirement.status === 'PASS' ? implemented : partial).add(key);
    }
    for (const requirement of response.mappedFrameworks ?? []) {
      const key = `${requirement.framework}:${requirement.requirement}`;
      (requirement.status === 'PASS' ? implemented : partial).add(key);
    }
    questionnaire.answers = [...knowledge]
      .sort((a, b) => a.id.localeCompare(b.id, 'en'))
      .map((entry): QuestionnaireAnswer => {
        const missing = entry.supports.find((citation) => !implemented.has(citation));
        if (missing === undefined) {
          return {
            id: entry.id,
            question: entry.question,
            answer: entry.answer,
            supports: [...entry.supports].sort(),
          };
        }
        return {
          id: entry.id,
          question: entry.question,
          withheld: true,
          reason: partial.has(missing)
            ? `supporting requirement is partial: ${missing}`
            : `supporting requirement is not published: ${missing}`,
        };
      });
  }

  assertSanitizedValue(questionnaire);
  return questionnaire;
}
