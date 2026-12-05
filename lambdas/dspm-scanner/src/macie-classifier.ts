import {
  Macie2Client,
  ListFindingsCommand,
  GetFindingsCommand,
  DescribeBucketsCommand,
} from '@aws-sdk/client-macie2';
import {
  matchLocation,
  type Classifier,
  type ClassificationMatch,
  type MatchLocation,
  type PiiType,
} from './classifier';

// Macie managed data identifier IDs (finding.classificationDetails.result
// .sensitiveData[].detections[].type) mapped to the scanner's data types. The
// per-country variants fold into one type each, matched by suffix below.
const MACIE_TYPES: Readonly<Record<string, PiiType>> = {
  AWS_CREDENTIALS: 'aws_secret_key',
  GCP_API_KEY: 'gcp_api_key',
  HTTP_BASIC_AUTH_HEADER: 'http_basic_auth',
  JSON_WEB_TOKEN: 'jwt',
  OPENSSH_PRIVATE_KEY: 'private_key',
  PGP_PRIVATE_KEY: 'private_key',
  PKCS: 'private_key',
  PUTTY_PRIVATE_KEY: 'private_key',
  STRIPE_CREDENTIALS: 'stripe_key',
  CREDIT_CARD_NUMBER: 'credit_card',
  'CREDIT_CARD_NUMBER_(NO_KEYWORD)': 'credit_card',
  CREDIT_CARD_EXPIRATION: 'card_expiration',
  CREDIT_CARD_MAGNETIC_STRIPE: 'card_magnetic_stripe',
  CREDIT_CARD_SECURITY_CODE: 'card_security_code',
  DATE_OF_BIRTH: 'date_of_birth',
  NAME: 'full_name',
  ADDRESS: 'address',
  BRAZIL_CEP_CODE: 'address',
  LATITUDE_LONGITUDE: 'gps_coordinates',
  HTTP_COOKIE: 'http_cookie',
  VEHICLE_IDENTIFICATION_NUMBER: 'vehicle_id',
  USA_SOCIAL_SECURITY_NUMBER: 'ssn',
  SPAIN_SOCIAL_SECURITY_NUMBER: 'national_id',
  UK_NATIONAL_INSURANCE_NUMBER: 'national_id',
  UK_ELECTORAL_ROLL_NUMBER: 'national_id',
  CANADA_SOCIAL_INSURANCE_NUMBER: 'national_id',
  CANADA_NATIONAL_IDENTIFICATION_NUMBER: 'national_id',
  ARGENTINA_TARJETA_SUBE: 'national_id',
  ARGENTINA_DNI_NUMBER: 'national_id',
  BRAZIL_RG_NUMBER: 'national_id',
  CHILE_RUT_NUMBER: 'national_id',
  COLOMBIA_CITIZENSHIP_CARD_NUMBER: 'national_id',
  FRANCE_NATIONAL_IDENTIFICATION_NUMBER: 'national_id',
  GERMANY_NATIONAL_IDENTIFICATION_NUMBER: 'national_id',
  INDIA_AADHAAR_NUMBER: 'national_id',
  ITALY_NATIONAL_IDENTIFICATION_NUMBER: 'national_id',
  MEXICO_CURP_NUMBER: 'national_id',
  SPAIN_DNI_NUMBER: 'national_id',
  ARGENTINA_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  ARGENTINA_ORGANIZATION_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  AUSTRALIA_TAX_FILE_NUMBER: 'tax_id',
  BRAZIL_CNPJ_NUMBER: 'tax_id',
  BRAZIL_CPF_NUMBER: 'tax_id',
  COLOMBIA_INDIVIDUAL_NIT_NUMBER: 'tax_id',
  COLOMBIA_ORGANIZATION_NIT_NUMBER: 'tax_id',
  FRANCE_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  GERMANY_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  INDIA_PERMANENT_ACCOUNT_NUMBER: 'tax_id',
  MEXICO_INDIVIDUAL_RFC_NUMBER: 'tax_id',
  MEXICO_ORGANIZATION_RFC_NUMBER: 'tax_id',
  SPAIN_NIE_NUMBER: 'tax_id',
  SPAIN_NIF_NUMBER: 'tax_id',
  SPAIN_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  UK_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  USA_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER: 'tax_id',
  CANADA_HEALTH_NUMBER: 'health_insurance_number',
  EUROPEAN_HEALTH_INSURANCE_CARD_NUMBER: 'health_insurance_number',
  FINLAND_EUROPEAN_HEALTH_INSURANCE_NUMBER: 'health_insurance_number',
  FRANCE_HEALTH_INSURANCE_NUMBER: 'health_insurance_number',
  UK_NHS_NUMBER: 'health_insurance_number',
  USA_HEALTH_INSURANCE_CLAIM_NUMBER: 'medicare_id',
  USA_MEDICARE_BENEFICIARY_IDENTIFIER: 'medicare_id',
  US_DRUG_ENFORCEMENT_AGENCY_NUMBER: 'dea_number',
  USA_NATIONAL_PROVIDER_IDENTIFIER: 'npi_number',
  USA_NATIONAL_DRUG_CODE: 'drug_code',
  USA_HEALTHCARE_PROCEDURE_CODE: 'procedure_code',
  MEDICAL_DEVICE_UDI: 'medical_device_id',
};

const MACIE_SUFFIXES: ReadonlyArray<[string, PiiType]> = [
  ['DRIVERS_LICENSE', 'drivers_license'],
  ['PASSPORT_NUMBER', 'passport_number'],
  ['BANK_ACCOUNT_NUMBER', 'bank_account'],
  ['PHONE_NUMBER', 'phone'],
];

export function macieDataType(id: string): PiiType | undefined {
  if (Object.prototype.hasOwnProperty.call(MACIE_TYPES, id)) return MACIE_TYPES[id];
  return MACIE_SUFFIXES.find(([suffix]) => id === suffix || id.endsWith(`_${suffix}`))?.[1];
}

export interface MacieScanner {
  getFindingsForBucket(
    name: string
  ): Promise<{ matches: ClassificationMatch[]; locations: Array<MatchLocation | null> }>;
  hasCoverage(name: string): Promise<boolean>;
  /** Buckets Macie knows about (admin + enabled members) in this Region. */
  listBuckets(): Promise<{ name: string; accountId: string }[]>;
}

export class MacieClassifier implements Classifier, MacieScanner {
  readonly name = 'macie';
  private client: Macie2Client;
  // Monitoring status from listBuckets, so a run asks Macie once instead of per bucket.
  private monitored?: Map<string, boolean>;

  constructor() {
    this.client = new Macie2Client({
      region: process.env.AWS_REGION || 'us-east-1',
      retryMode: 'adaptive',
      maxAttempts: 6,
    });
  }

  async classify(_content: string): Promise<ClassificationMatch[]> {
    return [];
  }

  // A failed lookup throws rather than reading as "not covered": the bucket
  // then fails the run, so a complete-run cleanup never drops its findings.
  async hasCoverage(bucketName: string): Promise<boolean> {
    if (this.monitored) return this.monitored.get(bucketName) ?? false;
    const result = await this.client.send(
      new DescribeBucketsCommand({
        criteria: { bucketName: { eq: [bucketName] } },
        maxResults: 1,
      })
    );
    return result.buckets?.[0]?.automatedDiscoveryMonitoringStatus === 'MONITORED';
  }

  async listBuckets(): Promise<{ name: string; accountId: string }[]> {
    const buckets: { name: string; accountId: string }[] = [];
    const monitored = new Map<string, boolean>();
    let nextToken: string | undefined;
    do {
      const result = await this.client.send(
        new DescribeBucketsCommand({ maxResults: 50, nextToken })
      );
      for (const bucket of result.buckets || []) {
        if (bucket.bucketName) {
          buckets.push({ name: bucket.bucketName, accountId: bucket.accountId || '' });
          monitored.set(
            bucket.bucketName,
            bucket.automatedDiscoveryMonitoringStatus === 'MONITORED'
          );
        }
      }
      nextToken = result.nextToken;
    } while (nextToken);
    this.monitored = monitored;
    return buckets;
  }

  // Each finding counts its detections, not its category. Errors propagate for
  // the same reason as in hasCoverage.
  async getFindingsForBucket(
    bucketName: string
  ): Promise<{ matches: ClassificationMatch[]; locations: Array<MatchLocation | null> }> {
    const listResult = await this.client.send(
      new ListFindingsCommand({
        findingCriteria: {
          criterion: {
            'resourcesAffected.s3Bucket.name': { eq: [bucketName] },
            category: { eq: ['CLASSIFICATION'] },
          },
        },
        maxResults: 50,
      })
    );

    const findingIds = listResult.findingIds || [];
    if (findingIds.length === 0) return { matches: [], locations: [] };

    const getResult = await this.client.send(
      new GetFindingsCommand({ findingIds: findingIds.slice(0, 50) })
    );

    const matches: ClassificationMatch[] = [];
    const locations: Array<MatchLocation | null> = [];
    const byType = new Map<PiiType, number>();

    // Each Macie finding covers one object; Macie keeps where in it the data is.
    for (const finding of getResult.findings || []) {
      const found: ClassificationMatch[] = [];
      for (const data of finding.classificationDetails?.result?.sensitiveData || []) {
        for (const detection of data.detections || []) {
          const piiType = macieDataType(detection.type || '');
          const count = Number(detection.count);
          if (!piiType || !Number.isSafeInteger(count) || count < 1) continue;
          byType.set(piiType, (byType.get(piiType) || 0) + count);
          found.push({ piiType, count, confidence: 0.95 });
        }
      }
      locations.push(
        matchLocation(finding.resourcesAffected?.s3Object?.key || '', found, finding.id)
      );
    }

    for (const [piiType, count] of byType) {
      matches.push({
        piiType,
        count,
        confidence: 0.95,
      });
    }

    return { matches, locations };
  }
}
