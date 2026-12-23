import { describe, expect, it } from "vitest";
import { durationText, timeLeft } from "./time";

const t0 = "2026-12-23T10:00:00Z";
const after = (s: number) => new Date(Date.parse(t0) + s * 1000).toISOString();

describe("durationText", () => {
  it("uses at most two units", () => {
    expect(durationText(t0, after(0.4))).toBe("under 1 s");
    expect(durationText(t0, after(42))).toBe("42 s");
    expect(durationText(t0, after(125))).toBe("2 min 5 s");
    expect(durationText(t0, after(3600))).toBe("1 h");
    expect(durationText(t0, after(90_000))).toBe("1 d 1 h");
  });

  it("says nothing without a usable pair of times", () => {
    expect(durationText(t0, null)).toBeNull();
    expect(durationText(null, t0)).toBeNull();
    expect(durationText(t0, after(-5))).toBeNull();
    expect(durationText("x", t0)).toBeNull();
  });
});

describe("timeLeft", () => {
  const now = Date.parse(t0);

  it("warns from 15 minutes on", () => {
    expect(timeLeft(after(3 * 3600 + 120), now)).toEqual({ text: "3 h 2 min", soon: false, over: false });
    expect(timeLeft(after(901), now)).toEqual({ text: "15 min", soon: false, over: false });
    expect(timeLeft(after(725), now)).toEqual({ text: "12 min", soon: true, over: false });
    expect(timeLeft(after(20), now)?.text).toBe("under 1 min");
  });

  it("past and unreadable", () => {
    expect(timeLeft(t0, now)).toEqual({ text: "time is up", soon: true, over: true });
    expect(timeLeft("never", now)).toBeNull();
  });
});
