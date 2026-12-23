import * as React from "react";
import { Eye, EyeOff } from "lucide-react";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

// An input with an eye button inside. The button keeps focus and caret in the field, and the
// text is hidden again when the form is submitted. Its name must not contain "password".
function PasswordInput({ className, ...props }: Omit<React.ComponentProps<"input">, "type" | "ref">) {
  const [shown, setShown] = React.useState(false);
  const ref = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    const form = ref.current?.form;
    const hide = () => setShown(false);
    form?.addEventListener("submit", hide);
    return () => form?.removeEventListener("submit", hide);
  }, []);

  function toggle() {
    const el = ref.current;
    const [start, end] = [el?.selectionStart ?? null, el?.selectionEnd ?? null];
    setShown((s) => !s);
    // some browsers move the caret when the type changes
    requestAnimationFrame(() => {
      if (el && document.activeElement === el) el.setSelectionRange(start, end);
    });
  }

  const Icon = shown ? EyeOff : Eye;
  return (
    <div className="relative">
      <Input
        ref={ref}
        type={shown ? "text" : "password"}
        spellCheck={false}
        autoCapitalize="none"
        autoCorrect="off"
        className={cn("pr-11", className)}
        {...props}
      />
      <button
        type="button"
        aria-label={shown ? "Hide characters" : "Show characters"}
        aria-pressed={shown}
        onMouseDown={(e) => e.preventDefault()}
        onClick={toggle}
        disabled={props.disabled}
        className="absolute inset-y-0 right-0 flex w-10 cursor-pointer items-center justify-center rounded-md text-muted-foreground hover:text-foreground active:scale-95 disabled:pointer-events-none"
      >
        <Icon aria-hidden="true" className="size-4" />
      </button>
    </div>
  );
}

export { PasswordInput };
