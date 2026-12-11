"use client";

import { Clock } from "lucide-react";
import { useEffect, useState } from "react";

import { formatApproxDuration } from "@/cloudsneeker/lib/scan-duration";

/** Connection to pre-select: the only connected one, if there is exactly one. */
export const soleProviderId = (
  providers: {
    id: string;
    attributes?: { connection?: { connected?: boolean | null } };
  }[],
): string => {
  const usable = providers.filter(
    (provider) => provider.attributes?.connection?.connected === true,
  );
  return usable.length === 1 ? usable[0].id : "";
};

/** Expected duration for the chosen connection, and what happens next. */
export const LaunchScanHint = ({ providerId }: { providerId: string }) => {
  const [estimate, setEstimate] = useState<{
    providerId: string;
    seconds: number | null;
  } | null>(null);

  useEffect(() => {
    if (!providerId) return;
    let cancelled = false;
    // Loaded lazily so the dialog's tests and first paint skip auth code.
    void import("@/cloudsneeker/actions/scan-estimate")
      .then(({ getTypicalScanDuration }) => getTypicalScanDuration(providerId))
      .then((seconds) => {
        if (!cancelled) setEstimate({ providerId, seconds });
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [providerId]);

  if (!providerId) return null;
  const seconds = estimate?.providerId === providerId ? estimate.seconds : null;
  return (
    <p className="text-text-neutral-secondary flex items-start gap-2 text-sm">
      <Clock className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
      <span>
        {seconds
          ? `Expected to take ${formatApproxDuration(seconds)}, based on recent scans of this connection. `
          : "A first scan of a large account can take over an hour. "}
        {/* No in-app push exists for finished scans, so promise only what alerts do. */}
        Progress shows in Scans, and alerts set to run after each scan notify
        you when it&apos;s done.
      </span>
    </p>
  );
};
