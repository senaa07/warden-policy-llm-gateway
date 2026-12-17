import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ProvenanceArg, ShownProvenance } from "@/api/types";
import { ProvenanceTree } from "./ProvenanceTree";

const prov = (args: Record<string, ProvenanceArg>): ShownProvenance => ({
  tool: "email.send",
  run_user: "priya",
  reasons: [],
  args,
});

describe("provenance tree", () => {
  it("shows public preview as text", () => {
    const { container } = render(
      <ProvenanceTree
        provenance={prov({ body: { preview: '"<script>x</script>"', producer: "p" } })}
      />,
    );
    expect(screen.getByText('"<script>x</script>"')).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();
  });

  it("withheld shows reason, no content", () => {
    const { container } = render(
      <ProvenanceTree
        provenance={prov({
          body: {
            preview_withheld: "not_a_reader",
            value_id: "val_SECRET",
            label: { readers: ["group:finance"], integrity: "trusted", confidentiality: "internal" },
          },
        })}
      />,
    );
    expect(screen.getByText(/you are not a reader/)).toBeTruthy();
    expect(screen.getByText(/group:finance/)).toBeTruthy();
    expect(container.textContent).not.toContain("val_SECRET");
  });

  it("producer and label", () => {
    render(
      <ProvenanceTree
        provenance={prov({
          to: {
            producer: "rag.search#tc_1",
            type: "string",
            label: { integrity: "untrusted", confidentiality: "public", readers: ["public"] },
            preview_withheld: "non_public",
          },
        })}
      />,
    );
    expect(screen.getByText("rag.search#tc_1")).toBeTruthy();
    expect(screen.getByText(/integrity untrusted/)).toBeTruthy();
    expect(screen.getByText(/not stored with the approval/)).toBeTruthy();
  });
});
