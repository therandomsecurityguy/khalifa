import type { Classifier, ClassificationMatch, PiiType } from './classifier';
import {
  luhn,
  validAadhaar,
  validCnpj,
  validCpf,
  validCuit,
  validDea,
  validIban,
  validInsee,
  validItin,
  validNhs,
  validNpi,
  validRoutingNumber,
  validRut,
  validSpanishId,
  validSsn,
  validTfn,
} from './validators';

// Scanned content is untrusted object bytes, so every pattern is linear:
// bounded repetitions only, no nested unbounded quantifiers.
interface Detector {
  type: PiiType;
  pattern: RegExp;
  confidence: number;
  /** Lowercase words, one of which must appear just before the match. */
  keywords?: readonly string[];
  /** Checks the value (capture group 1, else the whole match). */
  validate?: (value: string) => boolean;
}

const KEYWORD_WINDOW = 64;

// A labelled value: `<label>[:=#] <value>`, optionally quoted, as in JSON,
// YAML, CSV headers and key=value logs. The label is what Macie calls a
// keyword: these types are ambiguous without one. It may follow an underscore,
// as in a prefixed variable name like APP_OPENAI_API_KEY.
function labelled(label: string, value: string, flags = 'gi'): RegExp {
  return new RegExp(
    `(?<![A-Za-z0-9])(?:${label})["']?\\s{0,3}[:=#]?\\s{0,3}["']?(${value})\\b`,
    flags
  );
}

const NUM = '(?:[ _-]?(?:number|no\\.?|num|#|id))?';

// A quote as written in JSON, in a Python repr, or in JSON nested in a string.
const QUOTE = '\\\\{0,3}["\']';

// A chat message: a role and, later in the same object, its text.
function chatTurn(roleKey: string, roles: string, textKey: string): RegExp {
  return new RegExp(
    `${QUOTE}${roleKey}${QUOTE}\\s{0,3}:\\s{0,3}${QUOTE}(?:${roles})${QUOTE}[^{}]{0,160}?${QUOTE}(?:${textKey})${QUOTE}\\s{0,3}:`,
    'g'
  );
}

// Prompts stored beside their reply rather than as chat messages. Either half
// alone is too common a word to count, so each pair counts once.
const PROMPT_PAIRS: ReadonlyArray<readonly [RegExp, RegExp]> = [
  [
    new RegExp(`${QUOTE}(?:prompt|instruction)${QUOTE}\\s{0,3}:\\s{0,3}${QUOTE}`, 'g'),
    new RegExp(
      `${QUOTE}(?:completion|response|output|generated_text|model|max_tokens)${QUOTE}\\s{0,3}:`,
      'g'
    ),
  ],
  [/(?:\n\n|\\n\\n)Human:/g, /(?:\n\n|\\n\\n)Assistant:/g],
  [/### Instruction:/g, /### Response:/g],
];

function countPromptPairs(content: string): number {
  const occurrences = (pattern: RegExp) => content.match(pattern)?.length ?? 0;
  return PROMPT_PAIRS.reduce(
    (sum, [prompt, reply]) => sum + Math.min(occurrences(prompt), occurrences(reply)),
    0
  );
}

const hasDigit = (value: string) => /\d/.test(value);
const mixedCase = (value: string) => /[A-Z]/.test(value) && /[a-z]/.test(value) && /\d/.test(value);

function decodeBase64(value: string): string {
  return Buffer.from(value.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
}

function jwtHeader(token: string): boolean {
  try {
    const header = JSON.parse(decodeBase64(token.split('.')[0]));
    return typeof header === 'object' && header !== null && typeof header.alg === 'string';
  } catch {
    return false;
  }
}

function basicCredentials(value: string): boolean {
  const decoded = decodeBase64(value);
  return /^[\x20-\x7e]{1,256}:[\x20-\x7e]{1,256}$/.test(decoded);
}

function plausibleDate(value: string): boolean {
  const parts = value.split(/[/.-]/).map(Number);
  const [year, a, b] = parts[0] > 31 ? parts : [parts[2], parts[0], parts[1]];
  const month = a <= 12 ? a : b;
  const day = a <= 12 ? b : a;
  return year >= 1900 && year <= 2100 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

const KNOWN_KEY_PREFIX = /^(?:sk-|hf_|api_org_|r8_|gsk_|pplx-|nvapi-|lsv2_|pcsk_|tgp_)/;
const PLACEHOLDER = /^(?:\$\{?|<|\{\{|%|\*{3,}|x{3,}$|(?:password|passwd|pass|changeme|secret)$)/i;

const PERSON_NAME = /^[A-Z][a-z'’-]{1,30}(?: [A-Z][a-z'’-]{1,30}){0,3}$/;

function coordinates(value: string): boolean {
  const [lat, lon] = value.split(/[\s,;]+/).map(Number);
  return Math.abs(lat) <= 90 && Math.abs(lon) <= 180;
}

function validNino(value: string): boolean {
  return !/^(?:BG|GB|NK|KN|TN|NT|ZZ)/i.test(value.replace(/\s/g, ''));
}

const DETECTORS: readonly Detector[] = [
  // Credentials
  {
    type: 'aws_access_key',
    pattern: /\bAKIA[0-9A-Z]{16}\b/g,
    confidence: 0.95,
    validate: (value) => isValidAwsAccessKey(value),
  },
  {
    type: 'aws_secret_key',
    pattern: /(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])/g,
    confidence: 0.85,
    keywords: ['aws', 'secret'],
    validate: mixedCase,
  },
  {
    type: 'gcp_service_account',
    pattern: /"type"\s{0,3}:\s{0,3}"service_account"/g,
    confidence: 0.95,
  },
  { type: 'gcp_api_key', pattern: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g, confidence: 0.9 },
  {
    type: 'private_key',
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|PuTTY-User-Key-File-\d{1,2}:/g,
    confidence: 0.99,
  },
  {
    type: 'github_token',
    pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b/g,
    confidence: 0.95,
  },
  {
    type: 'slack_token',
    pattern: /\bxox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9-]{10,64}\b/g,
    confidence: 0.9,
  },
  { type: 'stripe_key', pattern: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,99}\b/g, confidence: 0.95 },
  {
    type: 'http_basic_auth',
    pattern: /\bAuthorization\s{0,3}:\s{0,3}Basic\s{1,3}([A-Za-z0-9+/]{8,512}={0,2})/gi,
    confidence: 0.95,
    validate: basicCredentials,
  },
  {
    type: 'jwt',
    pattern: /\beyJ[A-Za-z0-9_-]{10,2048}\.eyJ[A-Za-z0-9_-]{10,8192}\.[A-Za-z0-9_-]{10,1024}/g,
    confidence: 0.9,
    validate: jwtHeader,
  },

  // AI and infrastructure credentials
  {
    type: 'huggingface_token',
    pattern: /\b(?:hf_[A-Za-z0-9]{34,40}|api_org_[A-Za-z0-9]{34})\b/g,
    confidence: 0.95,
  },
  {
    type: 'wandb_api_key',
    pattern: labelled('wandb[ _-]?api[ _-]?key', '[A-Za-z0-9_-]{40,86}'),
    confidence: 0.9,
    validate: hasDigit,
  },
  {
    type: 'wandb_api_key',
    // ~/.netrc entry written by `wandb login`.
    pattern:
      /machine\s{1,8}api\.wandb\.ai\s{1,8}login\s{1,8}\S{1,128}\s{1,8}password\s{1,8}([A-Za-z0-9_-]{40,86})/g,
    confidence: 0.95,
  },
  {
    type: 'openai_api_key',
    pattern:
      /\b(?:sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/g,
    confidence: 0.95,
  },
  {
    type: 'anthropic_api_key',
    pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120}\b/g,
    confidence: 0.95,
  },
  {
    type: 'ai_service_key',
    pattern:
      /\b(?:r8_[A-Za-z0-9]{37}|gsk_[A-Za-z0-9]{52}|pplx-[A-Za-z0-9]{48}|nvapi-[A-Za-z0-9_-]{64}|lsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}|pcsk_[A-Za-z0-9_]{40,100})\b/g,
    confidence: 0.95,
  },
  {
    type: 'ai_service_key',
    pattern: labelled(
      '(?:openai|anthropic|cohere|co|mistral|fireworks|replicate|groq)[ _-]?api[ _-]?key|h(?:ugging)?f(?:ace)?[ _-]?(?:hub[ _-]?)?token',
      '[A-Za-z0-9_-]{32,100}'
    ),
    confidence: 0.85,
    // Prefixed keys are counted by their own patterns; placeholders are not keys.
    validate: (value) => hasDigit(value) && !KNOWN_KEY_PREFIX.test(value),
  },
  {
    type: 'cloudflare_api_token',
    pattern: labelled(
      'cloudflare[ _-]?api[ _-]?(?:token|key)|cf[ _-]?api[ _-]?(?:token|key)|cloudflare[ _-]?token|cf[ _-]?token',
      '[A-Za-z0-9_-]{37,40}'
    ),
    confidence: 0.85,
    validate: hasDigit,
  },
  {
    type: 'cloudflare_api_token',
    // Origin CA keys, and R2 secret access keys (64 hex) beside their label.
    pattern: /\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b/g,
    confidence: 0.95,
  },
  {
    type: 'cloudflare_api_token',
    pattern: labelled('r2[ _-]?secret[ _-]?access[ _-]?key', '[a-f0-9]{64}'),
    confidence: 0.9,
  },
  { type: 'vault_token', pattern: /\bhv[sbr]\.[A-Za-z0-9_-]{24,200}\b/g, confidence: 0.95 },
  {
    type: 'terraform_cloud_token',
    pattern: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,90}\b/g,
    confidence: 0.95,
  },
  { type: 'onepassword_token', pattern: /\bops_eyJ[A-Za-z0-9_-]{100,2000}/g, confidence: 0.95 },
  {
    type: 'datadog_api_key',
    pattern: labelled(
      '(?:dd|datadog)[ _-]?(?:api|app(?:lication)?)[ _-]?key',
      '[a-f0-9]{32}|[a-f0-9]{40}'
    ),
    confidence: 0.9,
  },
  {
    type: 'sentry_token',
    pattern: /\bsntry[us]_[A-Za-z0-9_=+/-]{40,300}/g,
    confidence: 0.95,
  },
  {
    type: 'grafana_token',
    pattern: /\b(?:glsa_[A-Za-z0-9]{32}_[a-f0-9]{8}|glc_[A-Za-z0-9+/]{32,400}={0,2})/g,
    confidence: 0.95,
  },
  {
    type: 'saas_api_token',
    pattern:
      /\b(?:lin_api_[A-Za-z0-9]{40}|ntn_[A-Za-z0-9]{40,50}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    confidence: 0.95,
  },
  {
    type: 'saas_api_token',
    pattern: labelled(
      'vercel[ _-]?(?:api[ _-]?)?token|pagerduty[ _-]?(?:api[ _-]?)?(?:token|key)|twilio[ _-]?(?:auth[ _-]?token|api[ _-]?secret)',
      '[A-Za-z0-9_+-]{20,64}'
    ),
    confidence: 0.85,
    validate: hasDigit,
  },
  {
    type: 'okta_api_token',
    pattern: /\bSSWS\s{1,3}(00[A-Za-z0-9_-]{40})\b/g,
    confidence: 0.95,
  },
  {
    type: 'okta_api_token',
    pattern: labelled('okta[ _-]?(?:api[ _-]?)?token', '00[A-Za-z0-9_-]{40}'),
    confidence: 0.9,
  },
  {
    type: 'database_credentials',
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|clickhouse|snowflake):\/\/[^\s:/@"']{1,64}:([^\s@/"']{1,128})@[^\s/"']{1,253}/g,
    confidence: 0.9,
    validate: (password) => !PLACEHOLDER.test(password),
  },
  {
    type: 'kubeconfig_credentials',
    pattern: /\bclient-key-data:\s{0,3}LS0tLS1CRUdJTi[A-Za-z0-9+/=]{20,8192}/g,
    confidence: 0.95,
  },
  { type: 'azure_storage_key', pattern: /\bAccountKey=[A-Za-z0-9+/]{86}==/g, confidence: 0.95 },
  { type: 'databricks_token', pattern: /\bdapi[a-f0-9]{32}(?:-\d)?\b/g, confidence: 0.9 },
  { type: 'gitlab_token', pattern: /\bgl(?:pat|rt)-[A-Za-z0-9_-]{20,64}\b/g, confidence: 0.95 },
  {
    type: 'package_registry_token',
    pattern:
      /\b(?:npm_[A-Za-z0-9]{36}|pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,300}|dckr_pat_[A-Za-z0-9_-]{27,64})\b/g,
    confidence: 0.95,
  },
  {
    type: 'slack_webhook',
    pattern:
      /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,12}\/B[A-Z0-9]{8,12}\/[A-Za-z0-9]{24}/g,
    confidence: 0.95,
  },

  // AI data: customer prompts and completions, and embedding vectors
  // One match per turn. `"role": "user"` without a message is a user record.
  {
    type: 'llm_conversation',
    pattern: chatTurn('role', 'user|assistant|human|model', 'content|parts'),
    confidence: 0.85,
  },
  {
    type: 'llm_conversation',
    // A system prompt alone may be application configuration, not customer data.
    pattern: chatTurn('role', 'system', 'content|parts'),
    confidence: 0.6,
  },
  {
    type: 'llm_conversation',
    pattern: chatTurn('from', 'human|gpt|user|assistant', 'value'),
    confidence: 0.85,
  },
  {
    type: 'llm_conversation',
    // Keys in sorted order, as written by `json.dumps(sort_keys=True)`.
    pattern:
      /"content"\s{0,3}:\s{0,3}"(?:[^"\\\n]|\\.){0,4000}"\s{0,3},\s{0,3}(?:"name"\s{0,3}:\s{0,3}"[^"\n]{0,64}"\s{0,3},\s{0,3})?"role"\s{0,3}:\s{0,3}"(?:user|assistant|human|model)"/g,
    confidence: 0.85,
  },
  {
    type: 'llm_conversation',
    // A user turn in a rendered chat template. Text must follow the marker: in
    // a tokenizer vocabulary or a template's source a quote or escape follows.
    pattern:
      /(?:<\|im_start\|>user|<\|start_header_id\|>user<\|end_header_id\|>|<start_of_turn>user|<\|user\|>|\[INST\])(?=(?:\\n|\s){0,4}[^\s'"\\])/g,
    confidence: 0.85,
  },
  {
    type: 'embeddings',
    pattern:
      /"(?:embeddings?|vector)"\s{0,3}:\s{0,3}\[\s{0,3}(?:-?\d\.\d{3,12}(?:e-?\d{1,3})?\s{0,3},\s{0,3}){32}/gi,
    confidence: 0.75,
  },

  // Card data (credit card numbers have their own two-stage scan below)
  {
    type: 'card_magnetic_stripe',
    pattern: /%B(\d{13,19})\^[A-Za-z /.'-]{2,26}\^\d{7,40}|;(\d{13,19})=\d{7,40}\?/g,
    confidence: 0.95,
    validate: luhn,
  },
  {
    type: 'card_security_code',
    pattern: labelled(
      'cvv2?|cvc2?|card[ _-]?security[ _-]?code|card[ _-]?verification(?:[ _-]?(?:code|value))?',
      '\\d{3,4}'
    ),
    confidence: 0.8,
  },
  {
    type: 'card_expiration',
    pattern: labelled(
      'exp(?:iry|iration)?(?:[ _-]?date)?|expires|valid[ _-]?(?:thru|through)',
      '(?:0[1-9]|1[0-2])\\s?/\\s?(?:\\d{4}|\\d{2})'
    ),
    confidence: 0.7,
  },

  // Bank accounts
  {
    type: 'bank_account',
    pattern: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g,
    confidence: 0.9,
    validate: validIban,
  },
  {
    type: 'bank_account',
    pattern: labelled(
      `bank[ _-]?account${NUM}|account[ _-]?(?:number|no\\.?|num|#)|acct${NUM}`,
      '\\d{8,17}'
    ),
    confidence: 0.75,
  },
  {
    type: 'bank_account',
    pattern: labelled(`routing${NUM}|aba${NUM}|rtn`, '\\d{9}'),
    confidence: 0.85,
    validate: validRoutingNumber,
  },
  {
    type: 'bank_account',
    pattern: labelled('sort[ _-]?code', '\\d{2}-?\\d{2}-?\\d{2}'),
    confidence: 0.75,
  },

  // Personal identifiers
  { type: 'ssn', pattern: /\b(\d{3}-\d{2}-\d{4})\b/g, confidence: 0.85, validate: validSsn },
  {
    type: 'ssn',
    pattern: labelled(`ssn${NUM}|social[ _-]?security${NUM}`, '\\d{9}|\\d{3} \\d{2} \\d{4}'),
    confidence: 0.9,
    validate: validSsn,
  },
  {
    type: 'national_id',
    pattern: labelled(`aadhaa?r${NUM}|uidai`, '\\d{4}[ -]?\\d{4}[ -]?\\d{4}'),
    confidence: 0.9,
    validate: validAadhaar,
  },
  {
    type: 'national_id',
    pattern: labelled('dni|nif|documento nacional de identidad', '\\d{8}-?[A-Z]'),
    confidence: 0.9,
    validate: validSpanishId,
  },
  {
    type: 'national_id',
    pattern: labelled(`sin|social[ _-]?insurance${NUM}`, '\\d{3}[ -]?\\d{3}[ -]?\\d{3}'),
    confidence: 0.85,
    validate: luhn,
  },
  {
    type: 'national_id',
    pattern: labelled(
      `national[ _-]?insurance${NUM}|nino|ni[ _-]?(?:number|no)`,
      '[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\\d{2} ?\\d{2} ?\\d{2} ?[A-D]'
    ),
    confidence: 0.85,
    validate: validNino,
  },
  {
    type: 'national_id',
    pattern:
      /\b([A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HM](?:AS|B[CS]|C[CLMSH]|D[FG]|G[TR]|HG|JC|M[CNS]|N[ETL]|OC|PL|Q[TR]|S[PLR]|T[CSL]|VZ|YN|ZS|NE)[B-DF-HJ-NP-TV-Z]{3}[A-Z\d]\d)\b/g,
    confidence: 0.9,
  },
  {
    type: 'national_id',
    pattern: labelled('rut', '\\d{1,2}\\.?\\d{3}\\.?\\d{3}-?[\\dkK]'),
    confidence: 0.9,
    validate: validRut,
  },
  {
    type: 'national_id',
    pattern: labelled(
      'rg|registro geral|carteira de identidade',
      '\\d{1,2}\\.?\\d{3}\\.?\\d{3}-?[\\dxX]'
    ),
    confidence: 0.7,
  },
  {
    type: 'national_id',
    pattern: labelled(
      'insee|nir|num[ée]ro de s[ée]curit[ée] sociale|s[ée]curit[ée] sociale',
      '[12] ?\\d{2} ?\\d{2} ?(?:\\d{2}|2[AB]) ?\\d{3} ?\\d{3} ?\\d{2}'
    ),
    confidence: 0.9,
    validate: validInsee,
  },
  {
    type: 'national_id',
    pattern: labelled('personalausweis(?:nummer)?|ausweisnummer', '[CFGHJKLMNPRTVWXYZ0-9]{9}'),
    confidence: 0.75,
    validate: hasDigit,
  },
  {
    type: 'national_id',
    pattern: /\b([A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z])\b/g,
    confidence: 0.85,
  },
  {
    type: 'national_id',
    pattern: labelled('dni|documento', '\\d{2}\\.\\d{3}\\.\\d{3}'),
    confidence: 0.7,
  },
  {
    type: 'national_id',
    pattern: labelled('c[ée]dula(?: de ciudadan[íi]a)?', '\\d{1,3}(?:\\.?\\d{3}){1,3}'),
    confidence: 0.7,
  },
  {
    type: 'national_id',
    pattern: labelled('nuss|n[úu]mero de la seguridad social', '\\d{2}[ /-]?\\d{8}[ /-]?\\d{2}'),
    confidence: 0.8,
  },
  {
    type: 'national_id',
    pattern: labelled(`electoral[ _-]?roll${NUM}`, '[A-Z]{2,3}[ -]?\\d{1,4}(?:[ -]?\\d{1,4})?'),
    confidence: 0.7,
  },
  {
    type: 'national_id',
    pattern: labelled(
      'permanent[ _-]?resident(?:[ _-]?(?:card|number|no))?|pr[ _-]?card',
      '[A-Z]{2}\\d{7}|\\d{8}'
    ),
    confidence: 0.75,
  },
  {
    type: 'national_id',
    pattern: labelled('(?:tarjeta )?sube', '6061[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{4}'),
    confidence: 0.85,
  },
  { type: 'tax_id', pattern: /\b(9\d{2}-\d{2}-\d{4})\b/g, confidence: 0.8, validate: validItin },
  {
    type: 'tax_id',
    pattern: labelled(`itin|tin|tax[ _-]?id(?:entification)?${NUM}`, '\\d{3}-?\\d{2}-?\\d{4}'),
    confidence: 0.8,
    validate: validItin,
  },
  {
    type: 'tax_id',
    pattern: labelled(
      'pan(?:[ _-]?(?:number|no|card))?|permanent[ _-]?account[ _-]?number',
      '[A-Z]{3}[ABCFGHLJPT][A-Z]\\d{4}[A-Z]'
    ),
    confidence: 0.85,
  },
  {
    type: 'tax_id',
    pattern: labelled('tfn|tax[ _-]?file[ _-]?(?:number|no)', '\\d{3}[ -]?\\d{3}[ -]?\\d{3}'),
    confidence: 0.9,
    validate: validTfn,
  },
  {
    type: 'tax_id',
    pattern: /\b(\d{3}\.\d{3}\.\d{3}-\d{2})\b/g,
    confidence: 0.85,
    validate: validCpf,
  },
  { type: 'tax_id', pattern: labelled('cpf', '\\d{11}'), confidence: 0.9, validate: validCpf },
  {
    type: 'tax_id',
    pattern: /\b(\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2})\b/g,
    confidence: 0.9,
    validate: validCnpj,
  },
  { type: 'tax_id', pattern: labelled('cnpj', '\\d{14}'), confidence: 0.9, validate: validCnpj },
  {
    type: 'tax_id',
    pattern: labelled('cuit|cuil', '\\d{2}-?\\d{8}-?\\d'),
    confidence: 0.9,
    validate: validCuit,
  },
  { type: 'tax_id', pattern: labelled('rfc', '[A-Z&Ñ]{3,4}\\d{6}[A-Z\\d]{3}'), confidence: 0.8 },
  { type: 'tax_id', pattern: labelled('nit', '\\d{3}\\.?\\d{3}\\.?\\d{3}-?\\d'), confidence: 0.75 },
  {
    type: 'tax_id',
    pattern: labelled('nie', '[XYZ]-?\\d{7}-?[A-Z]'),
    confidence: 0.9,
    validate: validSpanishId,
  },
  {
    type: 'tax_id',
    pattern: labelled('utr|unique[ _-]?taxpayer[ _-]?reference', '\\d{5} ?\\d{5}'),
    confidence: 0.8,
  },
  {
    type: 'tax_id',
    pattern: labelled(
      'steuer[ _-]?id(?:entifikationsnummer)?|steuernummer|idnr',
      '\\d{2} ?\\d{3} ?\\d{3} ?\\d{3}'
    ),
    confidence: 0.8,
  },
  {
    type: 'tax_id',
    pattern: labelled('num[ée]ro fiscal|spi', '[0-3]\\d ?\\d{2} ?\\d{3} ?\\d{3} ?\\d{3}'),
    confidence: 0.8,
  },
  {
    type: 'passport_number',
    pattern: labelled(
      `(?:passport|passeport|reisepass|pasaporte|passaporto)${NUM}`,
      '[A-Z0-9]{6,9}'
    ),
    confidence: 0.8,
    validate: hasDigit,
  },
  {
    type: 'drivers_license',
    pattern: labelled(
      `driver'?s?[ _-]?licen[cs]e${NUM}|dl[ _-]?(?:number|no|num|#)|f[üu]hrerschein(?:nummer)?|permis de conduire|patente di guida|(?:carnet|permiso) de conducir`,
      '[A-Z0-9][A-Z0-9-]{4,19}'
    ),
    confidence: 0.8,
    validate: hasDigit,
  },
  {
    type: 'date_of_birth',
    pattern: labelled(
      'dob|d\\.o\\.b\\.?|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthday|born(?: on)?',
      '\\d{4}-\\d{2}-\\d{2}|\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{4}'
    ),
    confidence: 0.85,
    validate: plausibleDate,
  },
  {
    type: 'full_name',
    pattern:
      /\b(?:full[ _-]?name|first[ _-]?name|last[ _-]?name|surname|customer[ _-]?name|patient[ _-]?name|cardholder(?:[ _-]?name)?|employee[ _-]?name|contact[ _-]?name|account[ _-]?holder(?:[ _-]?name)?)["']?\s{0,3}[:=]\s{0,3}["']?([^"'\n\r,;:={}<>]{2,60})/gi,
    confidence: 0.7,
    validate: (value) => PERSON_NAME.test(value.trim()),
  },
  {
    type: 'address',
    pattern:
      /\b\d{1,6} (?:[A-Z][a-z]{1,20} ){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Parkway|Pkwy|Circle|Highway|Hwy)\b/g,
    confidence: 0.6,
  },
  { type: 'address', pattern: labelled('cep', '\\d{5}-\\d{3}'), confidence: 0.8 },
  {
    type: 'email',
    pattern: /[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}/g,
    confidence: 0.4,
  },
  {
    type: 'phone',
    pattern: /(?<![\w+])\+\d{1,3}[ .-]?\(?\d{1,4}\)?(?:[ .-]?\d{2,4}){2,4}(?![\w])/g,
    confidence: 0.7,
    validate: (value) => {
      const digits = value.replace(/\D/g, '').length;
      return digits >= 8 && digits <= 15;
    },
  },
  {
    type: 'phone',
    pattern: labelled(
      `(?:tele)?phone${NUM}|tel|mobile${NUM}|cell${NUM}|fax|contact[ _-]?number`,
      '\\(?\\d{2,4}\\)?[ .-]?\\d{3,4}[ .-]?\\d{3,4}'
    ),
    confidence: 0.75,
  },
  {
    type: 'gps_coordinates',
    pattern:
      /\b(?:lat(?:itude)?[ _/-]?(?:lng|lon(?:gitude)?)?|coordinates?|gps|geo(?:location)?|location)["']?\s{0,3}[:=]\s{0,3}["'[(]?\s{0,3}(-?\d{1,2}\.\d{4,10}\s{0,3}[,;\s]\s{0,3}-?\d{1,3}\.\d{4,10})/gi,
    confidence: 0.8,
    validate: coordinates,
  },
  {
    type: 'gps_coordinates',
    pattern:
      /"lat(?:itude)?"\s{0,3}:\s{0,3}(-?\d{1,2}\.\d{4,10}\s{0,3},\s{0,3}"(?:lng|lon|longitude)"\s{0,3}:\s{0,3}-?\d{1,3}\.\d{4,10})/gi,
    confidence: 0.8,
    validate: (value) => coordinates(value.replace(/"[a-z]+"\s*:/gi, '')),
  },
  {
    type: 'vehicle_id',
    pattern: labelled(
      'vin|vehicle[ _-]?identification(?:[ _-]?number)?|fahrgestellnummer|n[úu]mero de bastidor|chassis(?:[ _-]?number)?',
      '[A-HJ-NPR-Z0-9]{17}'
    ),
    confidence: 0.85,
    validate: (value) => hasDigit(value) && /[A-Z]/i.test(value),
  },
  {
    type: 'http_cookie',
    pattern: /^(?:set-)?cookie\s{0,3}:\s{0,3}[^=\s;]{1,128}=/gim,
    confidence: 0.7,
  },

  // Health identifiers
  {
    type: 'health_insurance_number',
    pattern: labelled(`nhs${NUM}`, '\\d{3}[ -]?\\d{3}[ -]?\\d{4}'),
    confidence: 0.9,
    validate: validNhs,
  },
  {
    type: 'health_insurance_number',
    pattern: labelled(
      `health[ _-]?card${NUM}|ohip|health[ _-]?number|ramq|carte d'assurance maladie`,
      '\\d{4}[ -]?\\d{3}[ -]?\\d{3}(?:[ -]?[A-Z]{2})?|[A-Z]{4}\\d{8}'
    ),
    confidence: 0.8,
  },
  {
    type: 'health_insurance_number',
    pattern: labelled(
      `ehic|european[ _-]?health[ _-]?insurance(?:[ _-]?card)?${NUM}`,
      '\\d{10,20}'
    ),
    confidence: 0.8,
  },
  {
    type: 'health_insurance_number',
    pattern: labelled(
      "carte vitale|num[ée]ro d'assur[ée]",
      '[12] ?\\d{2} ?\\d{2} ?(?:\\d{2}|2[AB]) ?\\d{3} ?\\d{3} ?\\d{2}'
    ),
    confidence: 0.9,
    validate: validInsee,
  },
  {
    type: 'health_insurance_number',
    pattern: labelled(`health[ _-]?insurance${NUM}|insurance[ _-]?member${NUM}`, '[A-Z0-9]{6,20}'),
    confidence: 0.65,
    validate: hasDigit,
  },
  {
    type: 'medicare_id',
    pattern:
      /\b[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d-?[AC-HJKMNP-RT-Y]{2}\d{2}\b/g,
    confidence: 0.9,
    keywords: ['mbi', 'medicare', 'beneficiary'],
  },
  {
    type: 'medicare_id',
    pattern: labelled(
      `hicn|medicare(?:[ _-]?claim)?${NUM}|health[ _-]?insurance[ _-]?claim${NUM}`,
      '\\d{3}-?\\d{2}-?\\d{4}[ -]?[A-Z]\\d?'
    ),
    confidence: 0.85,
  },
  {
    type: 'dea_number',
    pattern: labelled(`dea(?:[ _-]?registration)?${NUM}`, '[A-Z][A-Z9]\\d{7}'),
    confidence: 0.9,
    validate: validDea,
  },
  {
    type: 'npi_number',
    pattern: labelled(`npi${NUM}|national[ _-]?provider[ _-]?identifier`, '\\d{10}'),
    confidence: 0.9,
    validate: validNpi,
  },
  {
    type: 'drug_code',
    pattern: labelled(
      'ndc(?:[ _-]?(?:code|number|no))?|national[ _-]?drug[ _-]?code',
      '\\d{4}-\\d{4}-\\d{2}|\\d{5}-\\d{3}-\\d{2}|\\d{5}-\\d{4}-\\d|\\d{11}'
    ),
    confidence: 0.85,
  },
  {
    type: 'procedure_code',
    pattern: labelled('hcpcs(?:[ _-]?(?:code|level ii))?', '[A-V]\\d{4}'),
    confidence: 0.8,
  },
  {
    type: 'medical_device_id',
    pattern: labelled(
      'udi|unique[ _-]?device[ _-]?identifier|device[ _-]?identifier',
      '\\(01\\)\\d{14}|01\\d{14}|\\+[A-Z]\\d{3}[A-Z0-9]{1,18}'
    ),
    confidence: 0.8,
  },
];

const HIGH_ENTROPY_THRESHOLD = 4.5;
const MIN_SECRET_LENGTH = 20;
const BASE64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';

function shannonEntropy(str: string): number {
  const freq = new Map<string, number>();
  for (const c of str) {
    freq.set(c, (freq.get(c) || 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Random base64 secrets mix upper case, lower case and digits; hashes and
// identifiers (hex digests, UUIDs, plain words) do not, so they are skipped.
function findHighEntropySecrets(content: string): string[] {
  const candidates: string[] = [];
  const tokens = content.match(/[A-Za-z0-9+/=_-]{20,}/g) || [];
  const seen = new Set<string>();
  for (const token of tokens) {
    if (seen.has(token)) continue;
    seen.add(token);
    if (token.length < MIN_SECRET_LENGTH) continue;
    const isBase64 = [...token].every((c) => BASE64_CHARS.includes(c));
    if (!isBase64 || !mixedCase(token)) continue;
    if (shannonEntropy(token) >= HIGH_ENTROPY_THRESHOLD) candidates.push(token);
  }
  return candidates;
}

// Credit cards are found in two stages so the regex itself stays linear.
// The old single pattern (lazy separator inside a bounded repetition) could
// backtrack exponentially on hostile input like "1 1 1 1 ..." and pin the
// scanner CPU on attacker-controlled object bytes. The candidate scan only
// matches bounded digit/separator spans; Luhn validation then runs over each
// 13-19-digit window so cards embedded next to other digit groups are still
// found without trusting any single greedy span.
const CREDIT_CARD_CANDIDATE_PATTERN = /[0-9](?:[ -]?[0-9]){11,35}/g;
const MIN_CARD_DIGITS = 13;
const MAX_CARD_DIGITS = 19;

function countCreditCards(span: string): number {
  const digits = span.replace(/\D/g, '');
  if (digits.length < MIN_CARD_DIGITS) return 0;
  // A span that strips to a card-sized number is validated as a whole; only
  // longer digit runs (e.g. cards glued to other numbers) need windowing.
  if (digits.length <= MAX_CARD_DIGITS) return luhn(digits) ? 1 : 0;
  const seen = new Set<string>();
  let count = 0;
  const maxStart = digits.length - MIN_CARD_DIGITS;
  for (let start = 0; start <= maxStart; start++) {
    const maxLength = Math.min(MAX_CARD_DIGITS, digits.length - start);
    for (let length = MIN_CARD_DIGITS; length <= maxLength; length++) {
      const window = digits.slice(start, start + length);
      if (seen.has(window)) continue;
      seen.add(window);
      if (luhn(window)) count++;
    }
  }
  return count;
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Decode(input: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const output: number[] = [];
  for (const char of input) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) return new Uint8Array(0);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

function crc32(data: Uint8Array): number {
  let crc = 0xffffffff;
  for (const byte of data) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function isValidAwsAccessKey(key: string): boolean {
  if (!/^[A-Z0-9]{20}$/.test(key)) return false;
  const decoded = base32Decode(key.slice(4));
  if (decoded.length !== 10) return false;
  const data = decoded.slice(0, 6);
  const checksum = ((decoded[6] << 24) | (decoded[7] << 16) | (decoded[8] << 8) | decoded[9]) >>> 0;
  return crc32(data) === checksum;
}

function countDetector(detector: Detector, content: string): number {
  let count = 0;
  for (const match of content.matchAll(detector.pattern)) {
    const value = match[1] ?? match[2] ?? match[0];
    if (detector.keywords) {
      const start = match.index ?? 0;
      const before = content.slice(Math.max(0, start - KEYWORD_WINDOW), start).toLowerCase();
      if (!detector.keywords.some((keyword) => before.includes(keyword))) continue;
    }
    if (detector.validate && !detector.validate(value)) continue;
    count++;
  }
  return count;
}

// Every type the detector table can emit; `classify` adds the two-stage card,
// prompt-pair and entropy types. Exported so the scanner's catalogue test can
// prove every type in the shared catalogue has an emitter.
export const REGEX_TYPES: readonly PiiType[] = [
  ...new Set(DETECTORS.map((detector) => detector.type)),
  'credit_card',
  'llm_conversation',
  'high_entropy_secret',
];

export class RegexClassifier implements Classifier {
  readonly name = 'regex';

  async classify(content: string): Promise<ClassificationMatch[]> {
    const byType = new Map<PiiType, ClassificationMatch>();
    const add = (piiType: PiiType, count: number, confidence: number) => {
      if (count === 0) return;
      const existing = byType.get(piiType);
      if (existing) {
        existing.count += count;
        existing.confidence = Math.max(existing.confidence, confidence);
      } else {
        byType.set(piiType, { piiType, count, confidence });
      }
    };

    for (const detector of DETECTORS) {
      add(detector.type, countDetector(detector, content), detector.confidence);
    }

    const creditCardCandidates = content.match(CREDIT_CARD_CANDIDATE_PATTERN) || [];
    add(
      'credit_card',
      creditCardCandidates.reduce((sum, span) => sum + countCreditCards(span), 0),
      0.6
    );
    add('llm_conversation', countPromptPairs(content), 0.75);
    add('high_entropy_secret', findHighEntropySecrets(content).length, 0.7);

    return [...byType.values()];
  }
}
