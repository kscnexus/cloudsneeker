"use client";

import { useEffect } from "react";

import { LAST_VISIT_COOKIE } from "@/cloudsneeker/lib/home-today";

const ONE_YEAR_SECONDS = 60 * 60 * 24 * 365;

/** Records this Home visit, so the next one can say what changed since. */
export const LastVisitMarker = ({ through }: { through: string }) => {
  useEffect(() => {
    document.cookie = `${LAST_VISIT_COOKIE}=${encodeURIComponent(through)}; path=/; max-age=${ONE_YEAR_SECONDS}; samesite=lax`;
  }, [through]);
  return null;
};
