import * as validators from './validators';

describe('validators', () => {
  test.each([
    ['validIban', 'DE89370400440532013000', 'DE89370400440532013001'],
    ['validRoutingNumber', '021000021', '021000022'],
    ['validSpanishId', '12345678Z', '12345678A'],
    ['validSpanishId', 'X1234567L', 'X1234567A'],
    ['validCpf', '529.982.247-25', '111.111.111-11'],
    ['validCnpj', '11.222.333/0001-81', '11.222.333/0001-82'],
    ['validRut', '12.345.678-5', '12.345.678-4'],
    ['validCuit', '20-12345678-6', '20-12345678-5'],
    ['validTfn', '123 456 782', '123 456 781'],
    ['validNhs', '943 476 5919', '943 476 5918'],
    ['validDea', 'AB1234563', 'AB1234564'],
    ['validNpi', '1234567893', '1234567890'],
    ['validAadhaar', '2341 2341 2346', '2341 2341 2345'],
    ['validInsee', '1 85 05 78 006 084 91', '1 85 05 78 006 084 92'],
    ['validSsn', '123-45-6789', '900-45-6789'],
    ['validItin', '912-70-1234', '912-40-1234'],
    ['luhn', '4111 1111 1111 1111', '4111 1111 1111 1112'],
  ] as const)('%s accepts %s and rejects %s', (name, valid, invalid) => {
    const check = validators[name] as (value: string) => boolean;
    expect(check(valid)).toBe(true);
    expect(check(invalid)).toBe(false);
  });
});
