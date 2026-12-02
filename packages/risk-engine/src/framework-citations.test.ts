import { getControlById, type ComplianceControlStatus } from './compliance-types';
import {
  FRAMEWORK_CITATIONS,
  aggregateMappedStatus,
  citationsByFramework,
  citationsForControl,
  isMappedFramework,
} from './framework-citations';

describe('FRAMEWORK_CITATIONS', () => {
  it('pins the reviewed requirement list', () => {
    expect(FRAMEWORK_CITATIONS.map((c) => `${c.framework}:${c.requirement}`)).toEqual([
      'SOC2:CC6.1',
      'SOC2:CC6.2',
      'SOC2:CC6.3',
      'SOC2:CC6.6',
      'SOC2:CC6.7',
      'SOC2:CC7.1',
      'SOC2:CC7.2',
      'SOC2:CC7.3',
      'SOC2:CC9.1',
      'ISO27001:A.5.15',
      'ISO27001:A.5.16',
      'ISO27001:A.5.17',
      'ISO27001:A.5.23',
      'ISO27001:A.5.33',
      'ISO27001:A.8.2',
      'ISO27001:A.8.3',
      'ISO27001:A.8.5',
      'ISO27001:A.8.8',
      'ISO27001:A.8.9',
      'ISO27001:A.8.12',
      'ISO27001:A.8.13',
      'ISO27001:A.8.15',
      'ISO27001:A.8.16',
      'ISO27001:A.8.20',
      'ISO27001:A.8.21',
      'ISO27001:A.8.24',
      'PCI_DSS:1.3',
      'PCI_DSS:1.4',
      'PCI_DSS:2.2',
      'PCI_DSS:3.5',
      'PCI_DSS:4.2',
      'PCI_DSS:6.3',
      'PCI_DSS:7.2',
      'PCI_DSS:8.3',
      'PCI_DSS:8.6',
      'PCI_DSS:10.2',
      'PCI_DSS:10.4',
      'NIST_800_53:AC-2',
      'NIST_800_53:AC-6',
      'NIST_800_53:AU-2',
      'NIST_800_53:AU-6',
      'NIST_800_53:CM-6',
      'NIST_800_53:CP-9',
      'NIST_800_53:IA-2',
      'NIST_800_53:IA-5',
      'NIST_800_53:RA-5',
      'NIST_800_53:SC-7',
      'NIST_800_53:SC-8',
      'NIST_800_53:SC-12',
      'NIST_800_53:SC-13',
      'NIST_800_53:SI-2',
      'NIST_800_53:SI-4',
      'NIST_CSF:ID.AM-01',
      'NIST_CSF:ID.RA-01',
      'NIST_CSF:ID.RA-03',
      'NIST_CSF:PR.AA-01',
      'NIST_CSF:PR.AA-03',
      'NIST_CSF:PR.AA-05',
      'NIST_CSF:PR.DS-01',
      'NIST_CSF:PR.DS-02',
      'NIST_CSF:PR.DS-11',
      'NIST_CSF:PR.PS-01',
      'NIST_CSF:PR.PS-04',
      'NIST_CSF:PR.IR-01',
      'NIST_CSF:DE.CM-01',
      'NIST_CSF:DE.CM-09',
      'NIST_CSF:DE.AE-02',
      'NIST_CSF:DE.AE-03',
      'ISO_27017:8.2',
      'ISO_27017:8.9',
      'ISO_27017:8.16',
      'ISO_27017:8.20',
      'ISO_27017:8.22',
      'ISO_27017:8.36',
      'ISO_27018:A.11.4',
      'ISO_27018:A.11.6',
      'ISO_42001:A.6.2.4',
      'ISO_42001:A.6.2.6',
      'ISO_42001:A.6.2.8',
      'ISO_42001:A.9.2',
      'NIST_AI_RMF:GOVERN 4.3',
      'NIST_AI_RMF:MEASURE 2.4',
      'NIST_AI_RMF:MEASURE 2.7',
      'NIST_AI_RMF:MEASURE 2.10',
      'NIST_AI_RMF:MANAGE 4.1',
    ]);
  });

  it('cites only canonical controls that exist', () => {
    for (const citation of FRAMEWORK_CITATIONS) {
      expect(citation.controls.length).toBeGreaterThan(0);
      expect(new Set(citation.controls).size).toBe(citation.controls.length);
      for (const id of citation.controls) {
        expect(getControlById(id)).toBeDefined();
      }
    }
  });

  it('records reviewed reasoning and display fields for every requirement', () => {
    for (const citation of FRAMEWORK_CITATIONS) {
      expect(citation.title.trim().length).toBeGreaterThan(0);
      expect(citation.description.trim().length).toBeGreaterThan(0);
      expect(citation.section.trim().length).toBeGreaterThan(0);
      expect(citation.why.trim().length).toBeGreaterThan(0);
    }
  });

  it('keeps requirement ids unique per framework', () => {
    const keys = FRAMEWORK_CITATIONS.map((c) => `${c.framework}:${c.requirement}`);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('classifies pluggable frameworks correctly', () => {
    expect(isMappedFramework('SOC2')).toBe(true);
    expect(isMappedFramework('ISO27001')).toBe(true);
    expect(isMappedFramework('PCI_DSS')).toBe(true);
    expect(isMappedFramework('NIST_800_53')).toBe(true);
    expect(isMappedFramework('NIST_CSF')).toBe(true);
    expect(isMappedFramework('ISO_27017')).toBe(true);
    expect(isMappedFramework('ISO_27018')).toBe(true);
    expect(isMappedFramework('ISO_42001')).toBe(true);
    expect(isMappedFramework('NIST_AI_RMF')).toBe(true);
    expect(isMappedFramework('CIS_AWS_FOUNDATIONS')).toBe(false);
    expect(isMappedFramework('KHALIFA_BASELINE')).toBe(false);
  });

  it('filters by framework and resolves the reverse index', () => {
    expect(citationsByFramework('SOC2')).toHaveLength(9);
    expect(citationsByFramework('ISO27001')).toHaveLength(17);
    expect(citationsByFramework('PCI_DSS')).toHaveLength(11);
    expect(citationsByFramework('NIST_800_53')).toHaveLength(15);
    expect(citationsByFramework('NIST_CSF')).toHaveLength(16);
    expect(citationsByFramework('ISO_27017')).toHaveLength(6);
    expect(citationsByFramework('ISO_27018')).toHaveLength(2);
    expect(citationsByFramework('ISO_42001')).toHaveLength(4);
    expect(citationsByFramework('NIST_AI_RMF')).toHaveLength(5);
    const citing = citationsForControl('1.5').map((c) => `${c.framework}:${c.requirement}`);
    expect(citing).toContain('SOC2:CC6.1');
    expect(citing).toContain('ISO27001:A.5.17');
    expect(citing).toContain('PCI_DSS:8.3');
    expect(citing).toContain('NIST_800_53:IA-2');
    expect(citing).toContain('NIST_CSF:PR.AA-03');
  });

  it('resolves the AI controls to their AI-framework requirements', () => {
    const citing = citationsForControl('KH-AI-2').map((c) => `${c.framework}:${c.requirement}`);
    expect(citing).toContain('ISO_42001:A.6.2.4');
    expect(citing).toContain('ISO_42001:A.9.2');
    expect(citing).toContain('NIST_AI_RMF:MEASURE 2.4');
    const privacy = citationsForControl('KH-AI-3').map((c) => `${c.framework}:${c.requirement}`);
    expect(privacy).toContain('NIST_AI_RMF:MEASURE 2.10');
  });
});

describe('aggregateMappedStatus', () => {
  const status = (...s: ComplianceControlStatus[]) => aggregateMappedStatus(s);

  it('fails when any mapped control fails', () => {
    expect(status('PASS', 'FAIL', 'PASS')).toBe('FAIL');
    expect(status('FAIL')).toBe('FAIL');
  });

  it('passes only when every mapped control passes', () => {
    expect(status('PASS', 'PASS')).toBe('PASS');
  });

  it('treats fully not-applicable requirements as not applicable', () => {
    expect(status('NOT_APPLICABLE', 'NOT_APPLICABLE')).toBe('NOT_APPLICABLE');
  });

  it('keeps manual or unevaluated controls from looking like a pass', () => {
    expect(status('PASS', 'MANUAL')).toBe('NOT_EVALUATED');
    expect(status('PASS', 'NOT_EVALUATED')).toBe('NOT_EVALUATED');
  });

  it('is unevaluated without any mapped status', () => {
    expect(status()).toBe('NOT_EVALUATED');
  });
});
