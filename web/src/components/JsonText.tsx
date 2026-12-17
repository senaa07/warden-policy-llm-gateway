// Server JSON as text: a React text child, never markup.
export function JsonText({ value }: { value: unknown }) {
  return (
    <pre className="whitespace-pre-wrap break-all rounded-md bg-muted p-2 text-xs">
      {JSON.stringify(value, null, 2)}
    </pre>
  );
}
