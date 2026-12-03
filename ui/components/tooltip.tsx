'use client';

import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { TONES } from './ui';

const GAP = 6;
const MARGIN = 8;
const MAX_WIDTH = 320;

/**
 * Shows `content` on hover or keyboard focus. Positioned against the viewport
 * (fixed), so a scrolling table or card never clips it, and kept on screen:
 * below the trigger, or above it near the bottom edge.
 */
export function Tooltip({ content, children }: { content: ReactNode; children: ReactNode }) {
  const id = useId();
  const trigger = useRef<HTMLSpanElement>(null);
  const [position, setPosition] = useState<{ top: number; left: number; above: boolean } | null>(
    null
  );

  const show = useCallback(() => {
    const rect = trigger.current?.getBoundingClientRect();
    if (!rect) return;
    const width = Math.min(MAX_WIDTH, window.innerWidth - 2 * MARGIN);
    const left = Math.max(MARGIN, Math.min(rect.left, window.innerWidth - width - MARGIN));
    const above = rect.bottom + 120 > window.innerHeight && rect.top > 120;
    setPosition({ top: above ? rect.top - GAP : rect.bottom + GAP, left, above });
  }, []);
  const hide = useCallback(() => setPosition(null), []);

  useEffect(() => {
    if (!position) return;
    const onKey = (event: KeyboardEvent) => event.key === 'Escape' && hide();
    window.addEventListener('keydown', onKey);
    window.addEventListener('scroll', hide, true);
    window.addEventListener('resize', hide);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', hide, true);
      window.removeEventListener('resize', hide);
    };
  }, [position, hide]);

  return (
    <span
      ref={trigger}
      tabIndex={0}
      aria-describedby={position ? id : undefined}
      className="inline-flex cursor-help rounded-full focus:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
      onMouseEnter={show}
      onMouseLeave={hide}
      onFocus={show}
      onBlur={hide}
    >
      {children}
      {position && (
        <span
          id={id}
          role="tooltip"
          className={`pointer-events-none fixed z-50 whitespace-normal rounded-md px-3 py-2 text-xs font-normal leading-snug shadow-lg ${TONES.tooltip}`}
          style={{
            top: position.top,
            left: position.left,
            maxWidth: MAX_WIDTH,
            transform: position.above ? 'translateY(-100%)' : undefined,
          }}
        >
          {content}
        </span>
      )}
    </span>
  );
}
