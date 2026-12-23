import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, it, expect, vi } from "vitest";

import type { ConnectionRow } from "../lib/connections";

import { ConnectionsInventory } from "./connections-inventory";

const { check, create } = vi.hoisted(() => ({
  check: vi.fn(),
  create: vi.fn(),
}));
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh: vi.fn() }) }));
vi.mock("@/actions/providers", () => ({
  startProviderConnectionChecks: check,
}));
vi.mock("@/actions/manage-groups/manage-groups", () => ({
  createProviderGroup: create,
}));
const rows: ConnectionRow[] = ["a", "b"].map((id) => ({
  id,
  identifier: id,
  alias: id,
  name: id,
  type: "iac",
  groupIds: [],
  names: [],
  category: "Repositories",
  status: "Never tested",
  checked: null,
  lastScan: "",
  duplicate: false,
}));
const props = {
  rows,
  groups: {},
  partial: false,
  canManage: true,
  used: 2,
  limit: 3,
};
describe("inventory actions", () => {
  it("also counts connections awaiting setup as never tested", () => {
    render(
      <ConnectionsInventory
        {...props}
        rows={rows.map((row) => ({ ...row, status: "Setup required" }))}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: /Never tested 2/ }));
    expect(screen.getByText("2 connections")).toBeVisible();
  });
  it("keeps creation and testing out of read-only views", () => {
    render(<ConnectionsInventory {...props} canManage={false} />);
    expect(screen.queryByText("Add connection")).toBeNull();
    expect(screen.queryByLabelText("Select page")).toBeNull();
  });
  it("requires confirmation and leaves rejected checks selected", async () => {
    check.mockResolvedValue({ a: { taskId: "task" }, b: { error: true } });
    render(<ConnectionsInventory {...props} />);
    fireEvent.click(screen.getByLabelText("Select page"));
    fireEvent.click(screen.getByText("Test connections"));
    expect(check).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Confirm tests"));
    await screen.findByText(/1 check queued/);
    expect(check).toHaveBeenCalledWith(["a", "b"]);
    expect(screen.getByLabelText("Select b")).toBeChecked();
    expect(screen.getByLabelText("Select a")).not.toBeChecked();
  });
  it("creates a new group without changing roles", async () => {
    create.mockResolvedValue({ data: { id: "group" } });
    render(<ConnectionsInventory {...props} />);
    fireEvent.click(screen.getByLabelText("Select page"));
    fireEvent.change(screen.getByLabelText("New group name"), {
      target: { value: " Dev " },
    });
    fireEvent.click(screen.getByText("Create group"));
    await waitFor(() => expect(create).toHaveBeenCalledOnce());
    const data = create.mock.calls[0][0];
    expect(data.get("name")).toBe("Dev");
    expect(data.has("roles")).toBe(false);
    expect(JSON.parse(data.get("providers"))).toEqual([
      { type: "providers", id: "a" },
      { type: "providers", id: "b" },
    ]);
    await screen.findByText(/Group created/);
  });
});
