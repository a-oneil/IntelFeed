import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { CopilotReply, CopilotReplyError } from "../CopilotReply";
import type { ToolTrace } from "@/utils/copilotWork";

const md = (text: string) => <p>{text}</p>;

const traces: ToolTrace[] = [
  { id: "a", name: "search_entries", args: { query: "APT29" }, status: "success", summary: "3 hits", at: 12 },
  { id: "b", name: "call_tool", args: { tool: "get_entity", args: { name: "APT29" } }, status: "success", at: 22 },
];
const content = "Let me look. Found it. APT29 is a Russian group.";

describe("CopilotReply", () => {
  it("folds a finished reply's work under one line and leads with the answer", () => {
    render(<CopilotReply content={content} traces={traces} live={false} ms={14_000} renderMarkdown={md} />);
    expect(screen.getByText("Worked 14s")).toBeInTheDocument();
    expect(screen.getByText("2 steps")).toBeInTheDocument();
    expect(screen.getByText("APT29 is a Russian group.")).toBeInTheDocument();
    // The text between steps is inside the folded <details>, not the answer.
    const fold = screen.getByText("Worked 14s").closest("details");
    expect(fold).not.toHaveAttribute("open");
    expect(fold).toContainElement(screen.getByText("Let me look."));
  });

  it("says what a running reply is doing and hides its steps until asked", () => {
    const onStop = vi.fn();
    const running: ToolTrace[] = [{ ...traces[0], status: "pending" }];
    render(
      <CopilotReply content="Let me look. " traces={running} live startedAt={Date.now()} renderMarkdown={md} onStop={onStop} />,
    );
    expect(screen.getByRole("status")).toHaveTextContent("Searching entries · APT29");
    expect(screen.queryByText("Search entries")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Show 1 step" }));
    expect(screen.getByText("Search entries")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Stop/ }));
    expect(onStop).toHaveBeenCalled();
  });

  it("marks a stopped reply", () => {
    render(<CopilotReply content="" traces={[traces[0]]} live={false} ms={5_000} stopped renderMarkdown={md} />);
    expect(screen.getByText("Stopped after 5s")).toBeInTheDocument();
    expect(screen.getByText("Stopped before an answer.")).toBeInTheDocument();
  });

  it("shows a reply with no tools as plain text", () => {
    render(<CopilotReply content="Just text." traces={[]} live={false} renderMarkdown={md} />);
    expect(screen.getByText("Just text.")).toBeInTheDocument();
    expect(screen.queryByRole("group")).not.toBeInTheDocument();
    expect(document.querySelector("details")).toBeNull();
  });
});

describe("CopilotReplyError", () => {
  it("offers Send again and Sign in when given them", () => {
    const retry = vi.fn();
    const signIn = vi.fn();
    render(<CopilotReplyError message="agy is not signed in." onRetry={retry} onSignIn={signIn} />);
    expect(screen.getByRole("alert")).toHaveTextContent("agy is not signed in.");
    fireEvent.click(screen.getByRole("button", { name: "Send again" }));
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(retry).toHaveBeenCalled();
    expect(signIn).toHaveBeenCalled();
  });
});
