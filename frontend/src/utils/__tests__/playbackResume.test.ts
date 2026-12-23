import { describe, it, expect } from "vitest";
import { RESUME_END_MARGIN_SECONDS, resumeStartSeconds } from "@/utils/playbackResume";

const saved = (position_seconds: number, is_completed = false) => ({ position_seconds, is_completed });

describe("resumeStartSeconds", () => {
  it("resumes from the saved position", () => {
    expect(resumeStartSeconds(saved(1250), 3600)).toBe(1250);
  });

  it("starts from the beginning when nothing is saved", () => {
    expect(resumeStartSeconds(null, 3600)).toBe(0);
    expect(resumeStartSeconds(undefined, 3600)).toBe(0);
    expect(resumeStartSeconds(saved(0), 3600)).toBe(0);
  });

  it("starts a completed episode from the beginning", () => {
    expect(resumeStartSeconds(saved(1250, true), 3600)).toBe(0);
  });

  it("starts from the beginning when the saved position is in the last seconds", () => {
    expect(resumeStartSeconds(saved(3600 - RESUME_END_MARGIN_SECONDS), 3600)).toBe(0);
    expect(resumeStartSeconds(saved(3599), 3600)).toBe(0);
    expect(resumeStartSeconds(saved(4000), 3600)).toBe(0);
    expect(resumeStartSeconds(saved(3600 - RESUME_END_MARGIN_SECONDS - 1), 3600)).toBe(3589);
  });

  it("uses the saved position when the duration is not known yet", () => {
    expect(resumeStartSeconds(saved(1250), null)).toBe(1250);
    expect(resumeStartSeconds(saved(1250), undefined)).toBe(1250);
    expect(resumeStartSeconds(saved(1250), NaN)).toBe(1250);
    expect(resumeStartSeconds(saved(1250), Infinity)).toBe(1250);
    expect(resumeStartSeconds(saved(1250), 0)).toBe(1250);
  });

  it("ignores a saved position that is not a usable number", () => {
    expect(resumeStartSeconds(saved(-5), 3600)).toBe(0);
    expect(resumeStartSeconds(saved(NaN), 3600)).toBe(0);
  });
});
