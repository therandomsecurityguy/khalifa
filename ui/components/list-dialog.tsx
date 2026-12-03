'use client';

import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { LINK, TextField } from '@/components/ui';

export interface ListDialogRow {
  id: string;
  name: string;
  href: string;
  detail: string;
}

// A "Show" link that opens a searchable, scrollable list in a modal dialog.
// The native <dialog> gives focus trapping, Esc to close and the backdrop.
export function ListDialog({
  title,
  description,
  detailLabel,
  rows,
  total,
}: {
  title: string;
  description: string;
  detailLabel: string;
  rows: ListDialogRow[];
  // How many exist; more than rows.length means the list was capped.
  total: number;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');

  useEffect(() => {
    const element = dialog.current;
    if (!element || !open) return;
    // jsdom has no showModal; the open attribute still renders the list.
    if (typeof element.showModal === 'function') element.showModal();
    else element.setAttribute('open', '');
  }, [open]);

  function close(): void {
    dialog.current?.close?.();
    setOpen(false);
    setQuery('');
  }

  if (rows.length === 0) return null;
  const term = query.trim().toLowerCase();
  const shown = term
    ? rows.filter((row) => `${row.name} ${row.detail}`.toLowerCase().includes(term))
    : rows;

  return (
    <>
      <button
        type="button"
        className="text-sm text-indigo-600 hover:text-indigo-900 hover:underline"
        onClick={() => setOpen(true)}
      >
        Show →
      </button>
      {open && (
        <dialog
          ref={dialog}
          aria-label={title}
          className="w-[min(36rem,calc(100vw-2rem))] max-h-[min(40rem,calc(100vh-3rem))] overflow-hidden rounded-lg p-0 shadow-xl backdrop:bg-gray-900/50 open:flex open:flex-col"
          onClose={close}
          onClick={(event) => {
            if (event.target === event.currentTarget) close();
          }}
        >
          <div className="flex items-start justify-between gap-3 border-b border-sky-200 bg-sky-100 px-5 py-4">
            <div>
              <h2 className="text-lg font-medium text-gray-900">{title}</h2>
              <p className="mt-1 text-sm text-gray-600">{description}</p>
            </div>
            <button
              type="button"
              className="rounded px-2 py-1 text-gray-600 hover:text-gray-900"
              aria-label="Close"
              onClick={close}
            >
              ✕
            </button>
          </div>
          <div className="border-b border-gray-200 px-5 py-3">
            <TextField
              label="Search"
              type="search"
              placeholder={`Name or ${detailLabel.toLowerCase()}`}
              value={query}
              maxLength={200}
              onChange={(event) => setQuery(event.target.value)}
            />
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto">
            <table className="w-full text-sm">
              <caption className="sr-only">{title}</caption>
              <thead className="sticky top-0 bg-gray-50 text-left text-xs uppercase tracking-wide text-gray-500">
                <tr>
                  <th className="px-5 py-2 font-medium">Name</th>
                  <th className="px-5 py-2 font-medium">{detailLabel}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-100">
                {shown.map((row) => (
                  <tr key={row.id}>
                    <td className="px-5 py-2 [overflow-wrap:anywhere]">
                      <Link href={row.href} className={LINK} title={row.id}>
                        {row.name}
                      </Link>
                    </td>
                    <td className="whitespace-nowrap px-5 py-2 tabular-nums text-gray-600">
                      {row.detail}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length === 0 && (
              <p className="px-5 py-4 text-sm text-gray-500">Nothing matches that search.</p>
            )}
          </div>
          {rows.length < total && (
            <p className="border-t border-gray-200 px-5 py-2 text-xs text-gray-500">
              Showing the first {rows.length} of {total}.
            </p>
          )}
        </dialog>
      )}
    </>
  );
}
