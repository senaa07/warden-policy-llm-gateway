import type { ReactNode } from "react";
import { CircleCheck } from "lucide-react";

// Inline "it worked" feedback next to the action (there are no toasts).
function SuccessNote({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="flex animate-enter items-center gap-2 text-sm font-medium">
      <CircleCheck aria-hidden="true" className="size-4 shrink-0 text-success" />
      <span>{children}</span>
    </p>
  );
}

export { SuccessNote };
