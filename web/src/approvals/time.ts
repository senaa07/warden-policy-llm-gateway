const SOON_MS = 15 * 60_000;

// "12 min", "2 h 5 min", "3 d 4 h": two units at most, rounded down.
function span(s: number): string {
  if (s < 60) return `${s} s`;
  const [big, small, unit, rest] =
    s < 3600
      ? [Math.floor(s / 60), s % 60, "min", "s"]
      : s < 86400
        ? [Math.floor(s / 3600), Math.floor((s % 3600) / 60), "h", "min"]
        : [Math.floor(s / 86400), Math.floor((s % 86400) / 3600), "d", "h"];
  return small ? `${big} ${unit} ${small} ${rest}` : `${big} ${unit}`;
}

// How long a run took; null while it has not ended or the times cannot be read.
export function durationText(start: string | null, end: string | null): string | null {
  const ms = start && end ? Date.parse(end) - Date.parse(start) : NaN;
  if (!(ms >= 0)) return null;
  return ms < 1000 ? "under 1 s" : span(Math.floor(ms / 1000));
}

// The time left to decide. `over` once the moment passed; the server still decides what happens.
export function timeLeft(expires: string, now: number): { text: string; soon: boolean; over: boolean } | null {
  const ms = Date.parse(expires) - now;
  if (Number.isNaN(ms)) return null;
  if (ms <= 0) return { text: "time is up", soon: true, over: true };
  // whole minutes from one minute up: seconds would need a faster clock and add nothing
  const s = Math.floor(ms / 1000);
  const text = s < 60 ? "under 1 min" : span(s - (s % 60));
  return { text, soon: ms <= SOON_MS, over: false };
}
