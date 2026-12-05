// Check digits and number-range rules for identifiers the pattern classifier
// finds. Each takes the candidate as matched and returns whether it can be a
// real identifier; a format match that fails here is not reported.

function digitsOf(value: string): number[] {
  return [...value.replace(/\D/g, '')].map(Number);
}

export function luhn(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length < 2) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let digit = digits[digits.length - 1 - i];
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

// US SSN: no area 000, 666 or 900-999, no group 00, no serial 0000.
export function validSsn(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length !== 9) return false;
  const area = Number(digits.slice(0, 3));
  return (
    area !== 0 &&
    area !== 666 &&
    area < 900 &&
    digits.slice(3, 5) !== '00' &&
    digits.slice(5) !== '0000'
  );
}

// US ITIN: starts with 9 and the middle group is 50-65, 70-88, 90-92 or 94-99.
export function validItin(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length !== 9 || digits[0] !== '9') return false;
  const group = Number(digits.slice(3, 5));
  return (
    (group >= 50 && group <= 65) ||
    (group >= 70 && group <= 88) ||
    (group >= 90 && group <= 92) ||
    group >= 94
  );
}

// IBAN lengths for the countries Macie covers (ISO 13616 registry).
// prettier-ignore
const IBAN_LENGTHS: Readonly<Record<string, number>> = {
  AD: 24, AE: 23, AL: 28, AT: 20, BA: 20, BE: 16, BG: 22, BR: 29, CH: 21, CR: 22,
  CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28, EE: 20, EG: 29, ES: 24, FI: 18, FO: 18,
  FR: 27, GB: 22, GE: 22, GL: 18, GR: 27, HR: 21, HU: 28, IE: 22, IS: 26, IT: 27,
  JO: 30, LI: 21, LT: 20, LU: 20, LV: 21, MC: 27, ME: 22, MK: 19, MR: 27, MT: 31,
  MU: 30, NL: 18, NO: 15, PL: 28, PT: 25, RO: 24, RS: 22, SE: 24, SI: 19, SK: 24,
  SM: 27, SN: 28, TL: 23, TN: 24, TR: 26, UA: 29, VG: 24, XK: 20,
};

export function validIban(value: string): boolean {
  const iban = value.replace(/\s/g, '').toUpperCase();
  if (IBAN_LENGTHS[iban.slice(0, 2)] !== iban.length) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const char of rearranged) {
    const code = char.charCodeAt(0);
    const chunk = code >= 65 ? String(code - 55) : char;
    for (const digit of chunk) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

// ABA routing number: weights 3, 7, 1 repeating.
export function validRoutingNumber(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 9) return false;
  const weights = [3, 7, 1, 3, 7, 1, 3, 7, 1];
  return digits.reduce((sum, digit, i) => sum + digit * weights[i], 0) % 10 === 0;
}

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

// India Aadhaar: 12 digits, first not 0 or 1, Verhoeff check digit.
export function validAadhaar(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 12 || digits[0] < 2) return false;
  let check = 0;
  digits.reverse().forEach((digit, i) => {
    check = VERHOEFF_D[check][VERHOEFF_P[i % 8][digit]];
  });
  return check === 0;
}

const DNI_LETTERS = 'TRWAGMYFPDXBNJZSQVHLCKE';

// Spain DNI (8 digits + letter) and NIE (X/Y/Z + 7 digits + letter).
export function validSpanishId(value: string): boolean {
  const id = value.replace(/[\s-]/g, '').toUpperCase();
  const match = /^([XYZ]?)(\d{7,8})([A-Z])$/.exec(id);
  if (!match) return false;
  const [, prefix, digits, letter] = match;
  if (prefix ? digits.length !== 7 : digits.length !== 8) return false;
  const number = Number(`${prefix ? 'XYZ'.indexOf(prefix) : ''}${digits}`);
  return DNI_LETTERS[number % 23] === letter;
}

// Brazil CPF: 11 digits, two mod-11 check digits, not all one digit.
export function validCpf(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 11 || digits.every((d) => d === digits[0])) return false;
  for (const length of [9, 10]) {
    const sum = digits.slice(0, length).reduce((acc, d, i) => acc + d * (length + 1 - i), 0);
    if (((sum * 10) % 11) % 10 !== digits[length]) return false;
  }
  return true;
}

// Brazil CNPJ: 14 digits, two weighted mod-11 check digits.
export function validCnpj(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 14 || digits.every((d) => d === digits[0])) return false;
  const weights = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  for (const length of [12, 13]) {
    const offset = 13 - length;
    const sum = digits.slice(0, length).reduce((acc, d, i) => acc + d * weights[i + offset], 0);
    const check = sum % 11 < 2 ? 0 : 11 - (sum % 11);
    if (check !== digits[length]) return false;
  }
  return true;
}

// Chile RUT: body digits with a mod-11 check character (0-9 or K).
export function validRut(value: string): boolean {
  const clean = value.replace(/[.\s]/g, '').toUpperCase();
  const match = /^(\d{7,8})-?([\dK])$/.exec(clean);
  if (!match) return false;
  let sum = 0;
  let factor = 2;
  for (const digit of [...match[1]].reverse()) {
    sum += Number(digit) * factor;
    factor = factor === 7 ? 2 : factor + 1;
  }
  const check = 11 - (sum % 11);
  const expected = check === 11 ? '0' : check === 10 ? 'K' : String(check);
  return expected === match[2];
}

// Argentina CUIT/CUIL: 11 digits, weighted mod-11 check digit.
export function validCuit(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 11) return false;
  const weights = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2];
  const sum = weights.reduce((acc, w, i) => acc + w * digits[i], 0);
  const check = 11 - (sum % 11);
  return (check === 11 ? 0 : check) === digits[10];
}

// Australia TFN: 9 digits, weighted sum divisible by 11.
export function validTfn(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 9) return false;
  const weights = [1, 4, 3, 7, 5, 8, 6, 9, 10];
  return weights.reduce((acc, w, i) => acc + w * digits[i], 0) % 11 === 0;
}

// UK NHS number: 10 digits, mod-11 check digit.
export function validNhs(value: string): boolean {
  const digits = digitsOf(value);
  if (digits.length !== 10) return false;
  const sum = digits.slice(0, 9).reduce((acc, d, i) => acc + d * (10 - i), 0);
  const check = 11 - (sum % 11);
  if (check === 10) return false;
  return (check === 11 ? 0 : check) === digits[9];
}

// US DEA registration: two letters, six digits and a check digit.
export function validDea(value: string): boolean {
  const match = /^[A-Z][A-Z9](\d{7})$/.exec(value.toUpperCase());
  if (!match) return false;
  const d = [...match[1]].map(Number);
  const sum = d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5]);
  return sum % 10 === d[6];
}

// US NPI: 10 digits, Luhn over the 80840 health-industry prefix.
export function validNpi(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  return digits.length === 10 && /^[12]/.test(digits) && luhn(`80840${digits}`);
}

// French INSEE (NIR): 13 digits plus a 2-digit key, 97 - (number mod 97).
// Corsican departments 2A/2B are mapped to 19/18 for the check.
export function validInsee(value: string): boolean {
  const clean = value.replace(/\s/g, '').toUpperCase();
  if (!/^[12]\d{4}(?:\d{2}|2A|2B)\d{6}\d{2}$/.test(clean)) return false;
  const body = clean.slice(0, 13).replace('2A', '19').replace('2B', '18');
  const key = Number(clean.slice(13));
  return 97 - Number(BigInt(body) % 97n) === key;
}
