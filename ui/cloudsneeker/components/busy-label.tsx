import { Loader2 } from "lucide-react";
import type { ReactNode } from "react";

/** Button text with a spinner while the work it started is running. */
export const BusyLabel = ({
  busy,
  children,
}: {
  busy: boolean;
  children: ReactNode;
}) => (
  <>
    {busy ? <Loader2 aria-hidden className="size-4 animate-spin" /> : null}
    {children}
  </>
);
