"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";

import { createProviderGroup } from "@/actions/manage-groups/manage-groups";
import { startProviderConnectionChecks } from "@/actions/providers";
import {
  categories,
  type ConnectionRow,
  connectionType,
  filterRows,
  guidance,
} from "@/cloudsneeker/lib/connections";
import { Button } from "@/components/shadcn";

import { LocalDate } from "./local-date";

interface Props {
  rows: ConnectionRow[];
  groups: Record<string, string>;
  partial: boolean;
  canManage: boolean;
  used?: number | null;
  limit?: number | null;
}
const field =
  "rounded-lg border border-border-neutral-secondary bg-transparent px-3 py-2 text-sm";
const size = 20;
const failed = (s: string) =>
  s === "Authentication failed" || s === "Connection unavailable";
export function ConnectionsInventory({
  rows,
  groups,
  partial,
  canManage,
  used,
  limit,
}: Props) {
  const router = useRouter();
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const [group, setGroup] = useState("");
  const [page, setPage] = useState(1);
  const [onlyDuplicates, setOnlyDuplicates] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [guide, setGuide] = useState("aws");
  const [confirm, setConfirm] = useState(false);
  const filtered = filterRows(
    rows,
    query,
    kind,
    status === "Failed" || status === "Never tested" ? "" : status,
    group,
  ).filter(
    (r) =>
      (!onlyDuplicates || r.duplicate) &&
      (status !== "Failed" || failed(r.status)) &&
      (status !== "Never tested" || (!r.checked && r.status !== "Connected")),
  );
  const pages = Math.max(1, Math.ceil(filtered.length / size));
  const current = Math.min(page, pages);
  const items = filtered.slice((current - 1) * size, current * size);
  const ids = selected.filter((id) => filtered.some((r) => r.id === id));
  const all = items.length > 0 && items.every((r) => ids.includes(r.id));
  const duplicates = rows.filter((r) => r.duplicate).length;
  const change = () => {
    setPage(1);
    setSelected([]);
    setConfirm(false);
  };
  const reset = () => {
    change();
    setQuery("");
    setStatus("");
    setGroup("");
    setKind("");
    setOnlyDuplicates(false);
  };
  async function run(action: "test" | "group") {
    if (!canManage || busy || !ids.length) return;
    setBusy(true);
    setMessage("");
    setConfirm(false);
    try {
      if (action === "group") {
        const form = new FormData();
        form.set("name", name.trim());
        form.set(
          "providers",
          JSON.stringify(ids.map((id) => ({ type: "providers", id }))),
        );
        const result = await createProviderGroup(form);
        if (!result?.data?.id) throw Error("group");
        setMessage("Group created for " + ids.length + " connections.");
        setName("");
        setSelected([]);
      } else {
        const result = await startProviderConnectionChecks(ids);
        const queued = ids.filter((id) => result[id]?.taskId);
        const rejected = ids.filter((id) => !result[id]?.taskId);
        setMessage(
          queued.length +
            (queued.length === 1 ? " check queued. " : " checks queued. ") +
            rejected.length +
            " could not start. Refresh after processing to see results.",
        );
        setSelected(rejected);
      }
      router.refresh();
    } catch {
      setMessage(
        "Could not confirm the operation. Refresh and check the results before retrying.",
      );
    } finally {
      setBusy(false);
    }
  }
  return (
    <section
      className="flex min-w-0 flex-col gap-5"
      aria-label="Connection inventory"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <p className="text-sm font-medium">
            Plan usage · {typeof used === "number" ? used : "Unavailable"} /{" "}
            {limit === undefined
              ? "Unknown"
              : limit === null
                ? "Unlimited"
                : limit}{" "}
            connections
          </p>
          <p className="text-text-neutral-secondary text-xs">
            View cloud accounts, repositories and services available to your
            role.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button asChild variant="outline">
            <Link href="/integrations">Delivery integrations</Link>
          </Button>
          <Button asChild variant="outline">
            <Link href="/mutelist">Manage hidden issues</Link>
          </Button>
          {canManage && (
            <Button asChild>
              <Link
                data-tour-id="add-provider-trigger"
                href="/providers?addProvider=true"
              >
                Add connection
              </Link>
            </Button>
          )}
        </div>
      </div>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {[
          "",
          "Connected",
          "Setup required",
          "Never tested",
          "Failed",
          "Disabled",
        ].map((s) => (
          <button
            key={s}
            type="button"
            className={
              field +
              " text-left aria-pressed:ring-2 aria-pressed:ring-teal-500"
            }
            aria-pressed={s === status}
            onClick={() => {
              reset();
              setStatus(s);
            }}
          >
            <span className="block text-xs">{s || "Total connections"}</span>{" "}
            <strong className="text-2xl tabular-nums">
              {
                rows.filter(
                  (r) =>
                    !s ||
                    (s === "Never tested"
                      ? !r.checked && r.status !== "Connected"
                      : r.status === s) ||
                    (s === "Failed" && failed(r.status)),
                ).length
              }
            </strong>
          </button>
        ))}
      </div>
      <p className="text-text-neutral-secondary text-xs">
        Never tested includes connections that still need setup. Select a count
        to filter the inventory.
      </p>
      <nav aria-label="Connection categories" className="flex flex-wrap gap-2">
        {["", ...categories].map((c) => (
          <button
            key={c}
            type="button"
            className="rounded-lg px-3 py-2 text-sm aria-pressed:bg-teal-800 aria-pressed:text-white"
            aria-pressed={kind === c}
            onClick={() => {
              change();
              setKind(c);
            }}
          >
            {c || "All connections"} (
            {rows.filter((r) => !c || r.category === c).length})
          </button>
        ))}
        <Link
          className="px-3 py-2 text-sm underline"
          href="/providers?tab=provider-groups"
        >
          Connection groups
        </Link>
      </nav>
      <div className="flex flex-wrap items-center gap-2">
        <input
          className={field + " min-w-0 flex-1 basis-64"}
          type="search"
          aria-label="Search connections"
          placeholder="Search names, accounts, repositories or groups"
          value={query}
          onChange={(e) => {
            change();
            setQuery(e.target.value);
          }}
        />
        <select
          aria-label="Connection status"
          className={field}
          value={status}
          onChange={(e) => {
            change();
            setStatus(e.target.value);
          }}
        >
          <option value="">All statuses</option>
          {[
            "Connected",
            "Setup required",
            "Never tested",
            "Failed",
            "Authentication failed",
            "Connection unavailable",
            "Disabled",
          ].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select
          className={field + " max-w-full"}
          aria-label="Connection group"
          value={group}
          onChange={(e) => {
            change();
            setGroup(e.target.value);
          }}
        >
          <option value="">All groups</option>
          {Object.entries(groups).map(([id, n]) => (
            <option key={id} value={id}>
              {n}
            </option>
          ))}
        </select>
        {duplicates > 0 && (
          <label className="text-sm">
            <input
              type="checkbox"
              checked={onlyDuplicates}
              onChange={() => {
                change();
                setOnlyDuplicates(!onlyDuplicates);
              }}
            />{" "}
            Possible duplicates ({duplicates})
          </label>
        )}
        <Button variant="outline" onClick={reset}>
          Clear filters
        </Button>
      </div>
      {canManage && (
        <details className={field}>
          <summary className="cursor-pointer font-medium">
            Connection setup guide
          </summary>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <select
              aria-label="Setup type"
              className={field}
              value={guide}
              onChange={(e) => setGuide(e.target.value)}
            >
              {Object.keys(guidance).map((t) => (
                <option key={t} value={t}>
                  {connectionType(t)}
                </option>
              ))}
            </select>
            <p>{guidance[guide]}</p>
          </div>
        </details>
      )}
      {canManage && ids.length > 0 && (
        <fieldset
          disabled={busy}
          className="flex flex-wrap items-center gap-2 rounded-xl border p-3"
        >
          <strong>{ids.length} selected</strong>
          <input
            className={field}
            placeholder="New group name"
            aria-label="New group name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <Button disabled={!name.trim()} onClick={() => run("group")}>
            Create group
          </Button>
          {confirm ? (
            <>
              <p>
                Contact {ids.length} selected services to check their
                connections?
              </p>
              <Button onClick={() => run("test")}>Confirm tests</Button>
              <Button variant="outline" onClick={() => setConfirm(false)}>
                Cancel
              </Button>
            </>
          ) : (
            <Button variant="outline" onClick={() => setConfirm(true)}>
              Test connections
            </Button>
          )}
          <Button
            variant="outline"
            onClick={() => {
              setSelected([]);
              setConfirm(false);
            }}
          >
            Deselect all
          </Button>
        </fieldset>
      )}
      <div role="status" className="text-sm">
        {busy ? "Processing…" : message}
      </div>
      <div className="flex flex-wrap justify-between gap-2 text-sm">
        <strong>{filtered.length} connections</strong>
        <Link className="underline" href="/providers?view=manage">
          Advanced management
        </Link>
      </div>
      {partial && (
        <p role="alert">
          Scan history is incomplete. Dates reflect available completed scans
          only.
        </p>
      )}
      <div className="border-border-neutral-secondary max-w-full overflow-x-auto rounded-xl border">
        <table className="w-full text-left text-sm">
          <thead>
            <tr className="bg-bg-neutral-secondary">
              {canManage && (
                <th className="p-3">
                  <input
                    type="checkbox"
                    aria-label="Select page"
                    checked={all}
                    disabled={busy || !items.length}
                    onChange={() => {
                      setConfirm(false);
                      setSelected(
                        all
                          ? ids.filter((id) => !items.some((r) => r.id === id))
                          : Array.from(
                              new Set([...ids, ...items.map((r) => r.id)]),
                            ),
                      );
                    }}
                  />
                </th>
              )}
              {[
                "Connection",
                "Type",
                "Groups",
                "Status",
                "Last successful scan",
                "Actions",
              ].map((h) => (
                <th className="p-3" key={h}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr
                key={r.id}
                className="border-border-neutral-secondary border-t"
              >
                {canManage && (
                  <td className="p-3">
                    <input
                      aria-label={"Select " + r.identifier}
                      type="checkbox"
                      checked={ids.includes(r.id)}
                      disabled={busy}
                      onChange={() => {
                        setConfirm(false);
                        setSelected(
                          ids.includes(r.id)
                            ? ids.filter((id) => id !== r.id)
                            : [...ids, r.id],
                        );
                      }}
                    />
                  </td>
                )}
                <td className="max-w-80 min-w-48 p-3 break-all">
                  <strong>{r.name}</strong>
                  {r.duplicate && (
                    <span className="block text-amber-700">
                      Possible duplicate
                    </span>
                  )}
                  <p className="text-text-neutral-secondary text-xs">
                    {r.identifier}
                  </p>
                </td>
                <td className="p-3">{connectionType(r.type)}</td>
                <td className="p-3">{r.names.join(", ") || "Ungrouped"}</td>
                <td className="min-w-36 p-3">
                  <span className="font-medium">{r.status}</span>
                  <p className="text-text-neutral-secondary text-xs">
                    {r.checked ? (
                      <>
                        Tested <LocalDate value={r.checked} day />
                      </>
                    ) : r.status === "Connected" ? (
                      "Test date unavailable"
                    ) : (
                      "Never tested"
                    )}
                  </p>
                </td>
                <td className="p-3">
                  {r.lastScan ? (
                    <LocalDate value={r.lastScan} day />
                  ) : partial ? (
                    "Unknown"
                  ) : (
                    "No completed scans"
                  )}
                </td>
                <td className="p-3">
                  <Link
                    href={
                      "/providers?view=manage&filter%5Bid__in%5D=" +
                      encodeURIComponent(r.id)
                    }
                    className="underline"
                  >
                    {canManage ? "Manage" : "Details"}
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {!items.length && (
          <p className="p-6 text-center">
            {rows.length
              ? "No connections match these filters."
              : "No connections yet."}
          </p>
        )}
      </div>
      <div className="flex items-center justify-end gap-3">
        <Button
          disabled={current <= 1}
          variant="outline"
          onClick={() => setPage(current - 1)}
        >
          Previous
        </Button>
        Page {current} of {pages}
        <Button
          disabled={current >= pages}
          variant="outline"
          onClick={() => setPage(current + 1)}
        >
          Next
        </Button>
      </div>
    </section>
  );
}
