import { useLayoutEffect, useRef, type ReactNode } from "react";
import { cn } from "@/lib/utils";

// A panel that opens in place. On open, focus goes to its first field (else to the panel itself,
// never to a button). On close, focus returns to the button that opened it, unless the user has
// already moved elsewhere. The opener calls focus() on itself: Safari does not do it on click.
export function FocusPanel({ label, block = "nearest", className, children }: {
  label: string;
  block?: ScrollLogicalPosition;
  className?: string;
  children: ReactNode;
}) {
  const align = useRef(block);
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current!;
    const opener = document.activeElement as HTMLElement | null;
    (el.querySelector<HTMLElement>("input, textarea") ?? el).focus({ preventScroll: true });
    el.scrollIntoView?.({ block: align.current });
    return () => {
      const now = document.activeElement;
      if (now === document.body || el.contains(now)) opener?.focus();
    };
  }, []);
  return (
    <div ref={ref} tabIndex={-1} role="region" aria-label={label} className={cn("min-w-0 animate-enter", className)}>
      {children}
    </div>
  );
}
