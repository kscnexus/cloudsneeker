"use client";

import { useEffect } from "react";

import { pageTitle } from "@/cloudsneeker/lib/format";

/** Names the browser tab after the page: "Issues · Cloudsneeker". */
export const DocumentTitle = ({ title }: { title: string }) => {
  useEffect(() => {
    if (title) document.title = pageTitle(title);
  }, [title]);
  return null;
};
