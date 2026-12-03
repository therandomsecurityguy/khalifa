import type { FindingLocations } from '@/lib/match-locations';
import { Card, LINK } from '@/components/ui';

const LOCATION_STEPS: Record<FindingLocations['kind'], string[]> = {
  object: [
    'Open each object and confirm the match is real data, not test or sample text.',
    'If it is a credential, rotate it first: anyone who could read the bucket may have copied it.',
    'Delete or redact the data, including older object versions.',
    'If the data belongs here, suppress its issue with the reason.',
  ],
  variable: [
    "Open the function's environment variables and confirm the value is a real credential.",
    'Rotate it, move it to Secrets Manager, and read it at run time.',
    'Remove the variable and redeploy the function.',
  ],
};

// Where the scanner found the data: object keys or variable names, never values.
export function WhereToLook({ findings, note }: { findings: FindingLocations[]; note: string }) {
  if (findings.length === 0) return null;
  return (
    <Card
      title="Where to look"
      description="Where the scan found the data, most matches first. Only names are kept, never the data."
    >
      <div className="space-y-6">
        {findings.map(({ resourceArn, kind, locations }) => (
          <div key={resourceArn}>
            <ul className="divide-y divide-gray-200">
              {locations.map((location) => (
                <li
                  key={`${location.macieFindingId ?? ''}:${location.ref}`}
                  className="py-3 first:pt-0"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                    <span className="break-all font-mono text-sm text-gray-900">
                      {location.ref}
                    </span>
                    {location.href && (
                      <a
                        href={location.href}
                        target="_blank"
                        rel="noopener noreferrer"
                        className={`${LINK} text-sm`}
                      >
                        {kind === 'object' ? 'Open in S3 console ↗' : 'Open in Lambda console ↗'}
                      </a>
                    )}
                  </div>
                  <div className="mt-1 text-xs text-gray-500">
                    {[
                      location.dataTypes.join(', '),
                      `${location.count} ${location.count === 1 ? 'match' : 'matches'}`,
                      location.macieFindingId && `Macie finding ${location.macieFindingId}`,
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </div>
                </li>
              ))}
            </ul>
            <h3 className="mt-4 text-sm font-medium text-gray-500">Next steps</h3>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm text-gray-900">
              {LOCATION_STEPS[kind].map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>
        ))}
        <p className="text-sm text-gray-500">{note}</p>
      </div>
    </Card>
  );
}
