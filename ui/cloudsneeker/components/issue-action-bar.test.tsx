import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { IssueActionBar } from "./issue-action-bar";

const { updateMock, refreshMock } = vi.hoisted(() => ({
  updateMock: vi.fn(),
  refreshMock: vi.fn(),
}));

vi.mock("@/cloudsneeker/actions/finding-triage", () => ({
  updateFindingTriage: updateMock,
}));
vi.mock("@/cloudsneeker/components/mute-findings-button", () => ({
  MuteFindingsButton: () => <button type="button">Hide…</button>,
}));
vi.mock("@/cloudsneeker/components/undo-toast", () => ({
  showUndoToast: vi.fn(),
}));
vi.mock("next/navigation", () => ({
  useRouter: () => ({ refresh: refreshMock }),
}));

const renderBar = (props = {}) =>
  render(
    <IssueActionBar
      findingUid="uid-1"
      status="open"
      assigneeId={null}
      users={[{ id: "user-1", name: "Ana" }]}
      canTriage
      muted={false}
      hideLabel="Governance finding"
      askAiHref="/lighthouse?prompt=x"
      {...props}
    />,
  );

describe("IssueActionBar", () => {
  beforeEach(() => {
    updateMock.mockReset().mockResolvedValue({ data: {} });
  });

  it("assigns the issue in one step", async () => {
    const user = userEvent.setup();
    renderBar();

    await user.selectOptions(screen.getByLabelText("Assign to…"), "user-1");

    await waitFor(() =>
      expect(updateMock).toHaveBeenCalledWith("uid-1", {
        assignee_id: "user-1",
      }),
    );
  });

  it("asks for a reason before marking an issue as not a problem", async () => {
    const user = userEvent.setup();
    renderBar();

    await user.selectOptions(
      screen.getByLabelText("Set status"),
      "false_positive",
    );
    expect(updateMock).not.toHaveBeenCalled();
    await user.type(
      screen.getByLabelText("Why is this not a problem?"),
      "Test bucket with no data",
    );
    await user.click(screen.getByRole("button", { name: /Mark as/ }));

    await waitFor(() =>
      expect(updateMock).toHaveBeenCalledWith("uid-1", {
        status: "false_positive",
        note: "Test bucket with no data",
      }),
    );
  });

  it("offers Ask AI to everyone and the rest only to people who can triage", () => {
    renderBar({ canTriage: false });

    expect(
      screen.getByRole("link", { name: "Ask AI about this" }),
    ).toHaveAttribute("href", "/lighthouse?prompt=x");
    expect(screen.queryByLabelText("Set status")).toBeNull();
    expect(screen.queryByRole("button", { name: "Hide…" })).toBeNull();
  });
});
