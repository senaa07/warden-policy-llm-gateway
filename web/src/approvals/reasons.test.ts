import { describe, expect, it } from "vitest";
import { reasonLines } from "./reasons";

describe("reason lines", () => {
  it("one line per real reason; no level, tag or unknown code is lost", () => {
    expect(
      reasonLines(
        "mail.send_email",
        [
          "EXTERNAL_RECIPIENT",
          "LITERAL_SENSITIVE:body:confidential:financial",
          "LITERAL_SENSITIVE:subject:confidential:financial",
          "TAG_APPROVAL:financial:body",
          "TAG_APPROVAL:financial:subject",
        ],
        "sena@gmail.com",
      ),
    ).toEqual([
      "The recipient is outside the company (sena@gmail.com).",
      "The subject and body are marked confidential (financial).",
    ]);
    expect(
      reasonLines("mail.send_email", [
        "LITERAL_SENSITIVE:body:restricted:secret",
        "LITERAL_SENSITIVE:subject:confidential:",
        "TAG_APPROVAL:financial:to",
        "SOMETHING_NEW:x",
      ]),
    ).toEqual([
      "SOMETHING_NEW:x",
      "The body is marked restricted (secret).",
      "The subject is marked confidential.",
      "The recipient is tagged financial.",
    ]);
    expect(reasonLines("mail.send_email", [])).toEqual([]);
  });
});
