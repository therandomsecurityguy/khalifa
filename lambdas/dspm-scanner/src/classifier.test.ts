import { DATA_TYPES } from '@khalifa/risk-engine';
import { RegexClassifier, isValidAwsAccessKey, REGEX_TYPES } from './regex-classifier';
import { matchLocation, promoteClassification, type ClassificationResult } from './classifier';

// The AWS key fixtures are assembled from parts so the source is not itself a
// contiguous secret-shaped literal, which GitHub push protection rejects.
const VALID_AWS_KEY = ['AKIA', 'CI2FM6E2XRLIB2GU'].join('');
const PLACEHOLDER_AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const COMMIT_SHA = '0123456789abcdef'.repeat(2) + 'ABCDEFAB';

describe('RegexClassifier', () => {
  const classifier = new RegexClassifier();

  test('detects checksum-valid AWS access keys and rejects placeholders', async () => {
    const content = `${VALID_AWS_KEY} some text ${PLACEHOLDER_AWS_KEY}`;
    const matches = await classifier.classify(content);
    const awsKeys = matches.filter((m) => m.piiType === 'aws_access_key');
    expect(awsKeys.length).toBe(1);
    expect(awsKeys[0].count).toBe(1);
    expect(awsKeys[0].confidence).toBe(0.95);
  });

  test('isValidAwsAccessKey validates the checksum', () => {
    expect(isValidAwsAccessKey(VALID_AWS_KEY)).toBe(true);
    expect(isValidAwsAccessKey(PLACEHOLDER_AWS_KEY)).toBe(false);
    expect(isValidAwsAccessKey('not-a-key')).toBe(false);
  });

  test('detects GitHub tokens', async () => {
    const content = 'token=ghp_' + 'A'.repeat(36) + ' and github_pat_' + 'B'.repeat(82);
    const matches = await classifier.classify(content);
    const github = matches.filter((m) => m.piiType === 'github_token');
    expect(github.length).toBe(1);
    expect(github[0].count).toBe(2);
  });

  test('detects Slack tokens', async () => {
    const content = ['xoxb', '123456789012', '123456789012', 'not-a-real-slack-token'].join('-');
    const matches = await classifier.classify(content);
    const slack = matches.filter((m) => m.piiType === 'slack_token');
    expect(slack.length).toBe(1);
    expect(slack[0].count).toBe(1);
  });

  test('detects Stripe live keys', async () => {
    const content = 'sk_live_' + 'a'.repeat(24);
    const matches = await classifier.classify(content);
    const stripe = matches.filter((m) => m.piiType === 'stripe_key');
    expect(stripe.length).toBe(1);
    expect(stripe[0].count).toBe(1);
  });

  test('detects private keys', async () => {
    const content =
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----';
    const matches = await classifier.classify(content);
    const privateKeys = matches.filter((m) => m.piiType === 'private_key');
    expect(privateKeys.length).toBe(1);
    expect(privateKeys[0].confidence).toBe(0.99);
  });

  test('detects JWT tokens', async () => {
    const content =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const matches = await classifier.classify(content);
    const jwts = matches.filter((m) => m.piiType === 'jwt');
    expect(jwts.length).toBe(1);
    expect(jwts[0].confidence).toBe(0.9);
  });

  test('detects valid credit cards with Luhn check', async () => {
    const content = '4111-1111-1111-1111 5500 0000 0000 0004';
    const matches = await classifier.classify(content);
    const cards = matches.filter((m) => m.piiType === 'credit_card');
    expect(cards.length).toBe(1);
    expect(cards[0].count).toBeGreaterThanOrEqual(1);
  });

  test('filters out invalid credit card numbers via Luhn check', async () => {
    const content = '1234-5678-9012-3456';
    const matches = await classifier.classify(content);
    const cards = matches.filter((m) => m.piiType === 'credit_card');
    expect(cards.length).toBe(0);
  });

  test('detects emails', async () => {
    const content = 'contact: admin@example.com, support@test.org';
    const matches = await classifier.classify(content);
    const emails = matches.filter((m) => m.piiType === 'email');
    expect(emails.length).toBe(1);
    expect(emails[0].count).toBe(2);
  });

  test('detects SSNs', async () => {
    const content = 'SSN: 123-45-6789';
    const matches = await classifier.classify(content);
    const ssns = matches.filter((m) => m.piiType === 'ssn');
    expect(ssns.length).toBe(1);
    expect(ssns[0].confidence).toBe(0.85);
  });

  test('detects GCP service account JSON', async () => {
    const content = '{"type": "service_account", "project_id": "my-project"}';
    const matches = await classifier.classify(content);
    const gcp = matches.filter((m) => m.piiType === 'gcp_service_account');
    expect(gcp.length).toBe(1);
    expect(gcp[0].confidence).toBe(0.95);
  });

  test('returns empty for clean content', async () => {
    const content = 'This is a normal text file with no secrets or PII data.';
    const matches = await classifier.classify(content);
    expect(matches.filter((m) => m.piiType !== 'high_entropy_secret')).toHaveLength(0);
  });

  test('detects high entropy strings as potential secrets', async () => {
    const content = 'token=Z8m5Wq3xK2vR7nYp1J4sL6tH9bF0cD2eG5iA8uM3oP6rS9wT2yU5';
    const matches = await classifier.classify(content);
    const secrets = matches.filter((m) => m.piiType === 'high_entropy_secret');
    expect(secrets.length).toBe(1);
    expect(secrets[0].confidence).toBe(0.7);
  });

  test('separator-heavy input cannot trigger super-linear backtracking', async () => {
    // The old credit-card pattern backtracked exponentially on exactly this
    // shape (lazy separator inside a bounded repetition); the linear candidate
    // scan must complete promptly and still classify correctly.
    const adversarial = '1 '.repeat(40_000);
    const started = Date.now();
    const matches = await classifier.classify(adversarial);
    const elapsed = Date.now() - started;

    expect(elapsed).toBeLessThan(5_000);
    const cards = matches.filter((m) => m.piiType === 'credit_card');
    expect(cards.length).toBe(0);
  });

  test('detects valid credit cards embedded in adversarial separator content', async () => {
    const content = '1 '.repeat(2000) + ' 4111-1111-1111-1111 ' + '1 '.repeat(20000);
    const matches = await classifier.classify(content);
    const cards = matches.filter((m) => m.piiType === 'credit_card');
    expect(cards.length).toBe(1);
    expect(cards[0].count).toBeGreaterThanOrEqual(1);
  });

  test('never leaks secret content in match output', async () => {
    const secret = PLACEHOLDER_AWS_KEY;
    const matches = await classifier.classify(`key=${secret}`);
    const serialized = JSON.stringify(matches);
    expect(serialized).not.toContain(secret);
    expect(serialized).not.toContain('sample');
    for (const match of matches) {
      expect(Object.keys(match).sort()).toEqual(['confidence', 'count', 'piiType']);
    }
  });
});

describe('promoteClassification', () => {
  test('promotes secret when private keys found', () => {
    const result: ClassificationResult = {
      piiTypes: ['private_key'],
      secretCount: 1,
      matches: [{ piiType: 'private_key', count: 1, confidence: 0.99 }],
      sampleSize: 10,
      skippedKms: 0,
      confidence: 0.99,
      scannedAt: new Date().toISOString(),
      classifier: 'regex',
    };
    const { classification, confidence } = promoteClassification(result);
    expect(classification).toBe('secret');
    expect(confidence).toBe(0.99);
  });

  test('promotes restricted for AWS access keys', () => {
    const result: ClassificationResult = {
      piiTypes: ['aws_access_key'],
      secretCount: 0,
      matches: [{ piiType: 'aws_access_key', count: 1, confidence: 0.95 }],
      sampleSize: 10,
      skippedKms: 0,
      confidence: 0.95,
      scannedAt: new Date().toISOString(),
      classifier: 'regex',
    };
    const { classification } = promoteClassification(result);
    expect(classification).toBe('restricted');
  });

  test('promotes restricted for emails with reduced confidence', () => {
    const result: ClassificationResult = {
      piiTypes: ['email'],
      secretCount: 0,
      matches: [{ piiType: 'email', count: 5, confidence: 0.4 }],
      sampleSize: 10,
      skippedKms: 0,
      confidence: 0.4,
      scannedAt: new Date().toISOString(),
      classifier: 'regex',
    };
    const { classification, confidence } = promoteClassification(result);
    expect(classification).toBe('restricted');
    expect(confidence).toBeLessThan(0.4);
  });

  test('falls back to internal for no PII', () => {
    const result: ClassificationResult = {
      piiTypes: [],
      secretCount: 0,
      matches: [],
      sampleSize: 10,
      skippedKms: 0,
      confidence: 0,
      scannedAt: new Date().toISOString(),
      classifier: 'regex',
    };
    const { classification } = promoteClassification(result);
    expect(classification).toBe('internal');
  });
});

describe('RegexClassifier coverage of Macie data types', () => {
  const classifier = new RegexClassifier();
  const typesIn = async (content: string) =>
    (await classifier.classify(content)).map((match) => match.piiType);

  test.each([
    ['aws_secret_key', 'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
    [
      'aws_secret_key',
      'İ'.repeat(40) + ' aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
    ],
    ['gcp_api_key', 'key=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'],
    ['private_key', '-----BEGIN PGP PRIVATE KEY BLOCK-----'],
    ['private_key', '-----BEGIN ENCRYPTED PRIVATE KEY-----'],
    ['private_key', 'PuTTY-User-Key-File-3: ssh-ed25519'],
    ['http_basic_auth', 'Authorization: Basic dXNlcjpwYXNzd29yZA=='],
    ['card_magnetic_stripe', '%B4111111111111111^DOE/JOHN^2512101000000000000?'],
    ['card_magnetic_stripe', ';4111111111111111=25121010000000000?'],
    ['card_security_code', '"cvv": "123"'],
    ['card_expiration', 'expiry: 09/27'],
    ['bank_account', 'iban DE89 3704 0044 0532 0130 00'],
    ['bank_account', 'GB82WEST12345698765432'],
    ['bank_account', 'account_number: 000123456789'],
    ['bank_account', 'routing number: 021000021'],
    ['bank_account', 'sort code 12-34-56'],
    ['ssn', 'ssn=123456789'],
    ['national_id', 'aadhaar: 2341 2341 2346'],
    ['national_id', 'DNI: 12345678Z'],
    ['national_id', 'SIN 046 454 286'],
    ['national_id', 'national insurance number: AB 12 34 56 C'],
    ['national_id', 'GODE561231HDFRRN09'],
    ['national_id', 'RUT: 12.345.678-5'],
    ['national_id', 'INSEE 1 85 05 78 006 084 91'],
    ['national_id', 'RSSMRA85T10A562S'],
    ['tax_id', 'ITIN 912-70-1234'],
    ['tax_id', 'PAN: ABCPE1234F'],
    ['tax_id', 'TFN 123 456 782'],
    ['tax_id', 'CPF 529.982.247-25'],
    ['tax_id', 'cnpj: 11.222.333/0001-81'],
    ['tax_id', 'CUIT 20-12345678-6'],
    ['tax_id', 'NIE X1234567L'],
    ['passport_number', 'passport_number: X1234567'],
    ['drivers_license', "driver's license: D1234-56789"],
    ['date_of_birth', 'date_of_birth: 1984-07-23'],
    ['full_name', '{"full_name": "Maria Garcia"}'],
    ['address', 'ships to 1600 Pennsylvania Avenue'],
    ['address', 'CEP: 01310-100'],
    ['phone', 'call +44 20 7946 0958'],
    ['phone', 'phone: (415) 555-0132'],
    ['gps_coordinates', 'location: 37.7749295, -122.4194155'],
    ['gps_coordinates', '{"lat": 37.7749295, "lng": -122.4194155}'],
    ['vehicle_id', 'VIN: 1HGCM82633A004352'],
    ['http_cookie', 'Cookie: session=abc123'],
    ['health_insurance_number', 'NHS number: 943 476 5919'],
    ['health_insurance_number', 'carte vitale 1 85 05 78 006 084 91'],
    ['medicare_id', 'medicare beneficiary 1EG4-TE5-MK73'],
    ['medicare_id', 'HICN: 123-45-6789A'],
    ['dea_number', 'DEA: AB1234563'],
    ['npi_number', 'NPI 1234567893'],
    ['drug_code', 'NDC 0002-3227-30'],
    ['procedure_code', 'HCPCS: J1100'],
    ['medical_device_id', 'UDI: (01)00844588003288'],
  ])('detects %s', async (type, content) => {
    expect(await typesIn(content)).toContain(type);
  });

  test.each([
    ['aws_secret_key', 'commit ' + COMMIT_SHA],
    ['phone', 'build 20261112 took 1234567890 ms'],
    ['phone', 'phone: 12'],
    ['ssn', 'id 000-12-3456 and 666-12-3456 and 912-34-5678'],
    ['bank_account', 'DE89370400440532013001'],
    ['national_id', 'DNI: 12345678A'],
    ['national_id', '"run": 12345678-5'],
    ['card_security_code', 'cid=1234 csc: 567'],
    ['national_id', 'SIN 046 454 287'],
    ['national_id', 'national insurance number: GB 12 34 56 C'],
    ['tax_id', 'CPF 111.111.111-11'],
    ['jwt', 'eyJub3Rqc29uIjp0cnVlfQ.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLWJ5dGVz'],
    ['http_basic_auth', 'Authorization: Basic bm9jb2xvbmhlcmU='],
    ['full_name', '{"full_name": "default policy for the bucket"}'],
    ['date_of_birth', 'dob: 1984-13-45'],
    ['gps_coordinates', 'location: 137.7749295, -122.4194155'],
    ['dea_number', 'DEA: AB1234564'],
    ['npi_number', 'NPI 1234567890'],
    ['health_insurance_number', 'NHS number: 943 476 5918'],
    ['medicare_id', '1EG4-TE5-MK73'],
    [
      'high_entropy_secret',
      'sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    ],
    ['high_entropy_secret', 'id 123e4567-e89b-12d3-a456-426614174000'],
  ])('does not report %s for a near miss', async (type, content) => {
    expect(await typesIn(content)).not.toContain(type);
  });

  test.each([
    ['openai_api_key', 'sk-proj-' + 'aB3_'.repeat(12)],
    ['anthropic_api_key', 'sk-ant-api03-' + 'aB3-'.repeat(23)],
    ['huggingface_token', 'hf_' + 'aB3'.repeat(12).slice(0, 34)],
    ['ai_service_key', 'gsk_' + 'aB3d'.repeat(13)],
    ['ai_service_key', 'MISTRAL_API_KEY=' + 'aB3'.repeat(11)],
    ['wandb_api_key', 'PROD_WANDB_API_KEY=' + 'a1'.repeat(20)],
    ['wandb_api_key', 'WANDB_API_KEY=' + 'a1'.repeat(20)],
    ['wandb_api_key', 'machine api.wandb.ai\n  login user\n  password ' + 'a1'.repeat(20)],
    ['cloudflare_api_token', 'CLOUDFLARE_API_TOKEN=' + 'aB3_'.repeat(10)],
    ['cloudflare_api_token', 'R2_SECRET_ACCESS_KEY=' + 'a1'.repeat(32)],
    ['vault_token', 'VAULT_TOKEN=hvs.' + 'aB3'.repeat(10)],
    ['terraform_cloud_token', 'aB3aB3aB3aB3aB.atlasv1.' + 'aB3'.repeat(22)],
    ['onepassword_token', 'OP_SERVICE_ACCOUNT_TOKEN=ops_eyJ' + 'aB3'.repeat(40)],
    ['datadog_api_key', 'DD_API_KEY=' + 'a1'.repeat(16)],
    ['sentry_token', 'sntrys_' + 'aB3'.repeat(20)],
    ['grafana_token', 'glsa_' + 'aB3'.repeat(11).slice(0, 32) + '_0a1b2c3d'],
    ['saas_api_token', 'lin_api_' + 'aB3'.repeat(14).slice(0, 40)],
    ['okta_api_token', 'Authorization: SSWS 00' + 'aB3'.repeat(14).slice(0, 40)],
    [
      'database_credentials',
      'DATABASE_URL=postgres://app:' + 'Pw9'.repeat(6) + '@db.internal:5432/app',
    ],
    ['kubeconfig_credentials', 'client-key-data: LS0tLS1CRUdJTi' + 'QUJD'.repeat(10)],
    ['azure_storage_key', 'AccountKey=' + 'aB3/'.repeat(21) + 'aB=='],
    ['databricks_token', 'dapi' + 'a1'.repeat(16)],
    ['gitlab_token', 'glpat-' + 'aB3_'.repeat(5)],
    ['package_registry_token', 'npm_' + 'aB3'.repeat(12)],
    ['slack_webhook', 'https://hooks.slack.com/services/T0000AAAA/B0000BBBB/' + 'aB3'.repeat(8)],
    ['llm_conversation', '{"messages": [{"role": "user", "content": "summarise my notes"}]}'],
    ['llm_conversation', '{"prompt": "hello", "completion": "hi there"}'],
    ['embeddings', '{"embedding": [' + Array(40).fill('0.0123').join(', ') + ']}'],
  ])('detects %s', async (type, content) => {
    expect(await typesIn(content)).toContain(type);
  });

  test.each([
    ['a named message', '{"role": "user", "name": "sam", "content": "hi"}'],
    ['sorted keys', '{"content": "say \\"hi\\" {now}", "role": "user"}'],
    ['a content array', '{"role":"user","content":[{"type":"text","text":"hi"}]}'],
    ['JSON nested in a string', '{"body": "{\\"role\\": \\"user\\", \\"content\\": \\"hi\\"}"}'],
    ['a Python repr', "[{'role': 'assistant', 'content': 'hi'}]"],
    ['Gemini contents', '{"role": "model", "parts": [{"text": "hi"}]}'],
    ['ShareGPT turns', '{"conversations": [{"from": "human", "value": "hi"}]}'],
    ['a completion request', '{"model": "meta-llama/Llama-3", "prompt": "hi", "stream": true}'],
    ['a reply before its prompt', '{"completion": "hello", "id": 7, "prompt": "hi"}'],
    ['an instruction record', '{"instruction": "Translate", "input": "hi", "output": "hola"}'],
    ['ChatML', '<|im_start|>user\nhi<|im_end|>\n<|im_start|>assistant\nhello<|im_end|>'],
    ['ChatML in a JSON string', '{"text": "<|im_start|>user\\nhi<|im_end|>"}'],
    ['a Llama 3 turn', '<|start_header_id|>user<|end_header_id|>\n\nhi<|eot_id|>'],
    ['a Gemma turn', '<start_of_turn>user\nhi<end_of_turn>'],
    ['an instruct turn', '{"text": "<s>[INST] hi [/INST] hello</s>"}'],
    ['a Human and Assistant transcript', 'log\n\nHuman: hi\n\nAssistant: hello'],
    ['an instruction template', '### Instruction:\nTranslate\n\n### Response:\nhola'],
  ])('detects prompts in %s', async (_shape, content) => {
    expect(await typesIn(content)).toContain('llm_conversation');
  });

  test.each([
    ['a user record', '{"id": 7, "role": "user", "email": "sam@example.com"}'],
    ['a role in another object', '{"role": "user", "profile": {"content": "bio"}}'],
    ['a prompt with no reply', '{"prompt": "Enter a value", "default": "none"}'],
    ['a reply with no prompt', '{"model": "gpt", "response": "ok"}'],
    ['a prompt that is not text', '{"prompt": {"type": "string"}, "model": "x"}'],
    ['a chat template', "{{ '<|im_start|>user\\n' + message['content'] + '<|im_end|>' }}"],
    ['an instruct template', "{{ '[INST] ' + message['content'] + ' [/INST]' }}"],
    ['a tokenizer vocabulary', '{"[INST]": 3, "[/INST]": 4, "<|user|>": 32010}'],
    ['prose', 'The user role sends content and the assistant replies. Human: yes.'],
  ])('does not report prompts for %s', async (_shape, content) => {
    expect(await typesIn(content)).not.toContain('llm_conversation');
  });

  test('reports a system prompt alone at lower confidence', async () => {
    const matches = await classifier.classify('{"role": "system", "content": "Be brief."}');
    expect(matches.find((match) => match.piiType === 'llm_conversation')).toEqual({
      piiType: 'llm_conversation',
      count: 1,
      confidence: 0.6,
    });
  });

  test('counts each turn once', async () => {
    const turns = [
      '{"role": "system", "content": "Be brief."}',
      '{"role": "user", "content": "hi"}',
      '{"content": "hello", "role": "assistant"}',
    ].join(',');
    const matches = await classifier.classify(`{"messages": [${turns}]}`);
    expect(matches.find((match) => match.piiType === 'llm_conversation')?.count).toBe(3);
  });

  test('prompt detectors stay linear on hostile input', async () => {
    const hostile = [
      '"role":"user"' + ',"a":1'.repeat(40_000),
      '"role":"user",'.repeat(20_000),
      '"content":"' + '\\"'.repeat(40_000),
      '"content":"x",'.repeat(20_000),
      '[INST]' + '\\n'.repeat(40_000),
      '"prompt":"'.repeat(20_000),
    ].join('\n');
    const started = Date.now();
    await classifier.classify(hostile);
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  test.each([
    ['database_credentials', 'postgres://app:${DB_PASSWORD}@db.internal:5432/app'],
    ['database_credentials', 'mysql://root:password@localhost/test'],
    ['ai_service_key', 'OPENAI_API_KEY=<your-key-here-not-a-real-key-at-all>'],
    ['ai_service_key', 'OPENAI_API_KEY=sk-proj-' + 'aB3_'.repeat(12)],
    ['cloudflare_api_token', 'CLOUDFLARE_API_TOKEN=your-cloudflare-api-token-goes-here'],
    ['embeddings', '{"embedding": [0.1, 0.2]}'],
  ])('does not report %s for a placeholder', async (type, content) => {
    expect(await typesIn(content)).not.toContain(type);
  });

  test('labelled detectors stay linear on hostile input', async () => {
    const hostile = ['passport: ', 'ssn=', 'location: 1.', 'Authorization: Basic '].join(
      'x'.repeat(50_000)
    );
    const started = Date.now();
    await classifier.classify(hostile + ' 1'.repeat(50_000));
    expect(Date.now() - started).toBeLessThan(5_000);
  });
});

describe('matchLocation', () => {
  const found = [{ piiType: 'ssn' as const, count: 2, confidence: 0.9 }];

  it('keeps a plain key with its types and count', () => {
    expect(matchLocation('exports/users.csv', found)).toEqual({
      ref: 'exports/users.csv',
      piiTypes: ['ssn'],
      count: 2,
    });
  });

  it('drops keys that could disguise themselves or are not real S3 keys', () => {
    expect(matchLocation('a\nfake line', found)).toBeNull();
    expect(matchLocation('invoice\u202etxt.exe', found)).toBeNull();
    expect(matchLocation('é'.repeat(513), found)).toBeNull();
    expect(matchLocation('', found)).toBeNull();
    expect(matchLocation('clean.txt', [])).toBeNull();
  });
});

describe('data type catalogue coverage', () => {
  // The catalogue is shared with the API and the UI; a type may only be listed
  // if an emitter can actually produce it.
  test('every catalogued type has an emitter', () => {
    const emitted = new Set<string>([...REGEX_TYPES, 'model_weights', 'pickled_model']);
    expect(Object.keys(DATA_TYPES).filter((type) => !emitted.has(type))).toEqual([]);
  });
});
