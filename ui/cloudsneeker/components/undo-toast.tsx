"use client";

import { ToastAction } from "@/components/shadcn/toast/Toast";
import { toast } from "@/components/shadcn/toast/use-toast";

/** "Status set to Fixed. Undo": a toast whose button reverts the change. */
export const showUndoToast = (message: string, onUndo: () => void) =>
  toast({
    title: message,
    action: (
      <ToastAction altText="Undo" onClick={onUndo}>
        Undo
      </ToastAction>
    ),
  });
