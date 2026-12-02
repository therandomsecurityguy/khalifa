import { ComplianceService } from '../services/compliance-service';

describe('ComplianceService', () => {
  it('lists the supported frameworks, canonical first', async () => {
    const service = new ComplianceService({
      reportsTableName: undefined,
    });
    const summaries = await service.listFrameworks();
    expect(summaries.map((s) => s.framework)).toEqual([
      'CIS_AWS_FOUNDATIONS',
      'KHALIFA_BASELINE',
      'SOC2',
      'ISO27001',
      'PCI_DSS',
      'NIST_800_53',
      'NIST_CSF',
      'ISO_27017',
      'ISO_27018',
      'ISO_42001',
      'NIST_AI_RMF',
    ]);
    // Mapped frameworks report their requirement counts, not canonical controls.
    const soc2 = summaries.find((s) => s.framework === 'SOC2');
    expect(soc2?.totalControls).toBe(9);
    expect(soc2?.version).toBe('2017');
    expect(summaries.find((s) => s.framework === 'PCI_DSS')?.totalControls).toBe(11);
    expect(summaries.find((s) => s.framework === 'NIST_800_53')?.totalControls).toBe(15);
    const csf = summaries.find((s) => s.framework === 'NIST_CSF');
    expect(csf?.totalControls).toBe(16);
    expect(csf?.version).toBe('2.0');
    const iso27017 = summaries.find((s) => s.framework === 'ISO_27017');
    expect(iso27017?.totalControls).toBe(6);
    expect(iso27017?.version).toBe('2026');
    const iso27018 = summaries.find((s) => s.framework === 'ISO_27018');
    expect(iso27018?.totalControls).toBe(2);
    expect(iso27018?.version).toBe('2025');
    expect(summaries.find((s) => s.framework === 'ISO_42001')?.totalControls).toBe(4);
    expect(summaries.find((s) => s.framework === 'NIST_AI_RMF')?.totalControls).toBe(5);
  });

  it('returns framework summary with control counts', async () => {
    const service = new ComplianceService({});
    const summary = await service.getFrameworkSummary('CIS_AWS_FOUNDATIONS');
    expect(summary.framework).toBe('CIS_AWS_FOUNDATIONS');
    expect(summary.totalControls).toBeGreaterThan(0);
    expect(summary.automatedControls).toBeGreaterThan(0);
    expect(summary.version).toBe('3.0.0');
    expect(summary.summary).toEqual({
      totalControls: summary.totalControls,
      passed: 0,
      failed: 0,
      manual: summary.manualControls,
      notApplicable: 0,
      notEvaluated: summary.automatedControls,
      coveragePercent: 0,
    });
  });
});
