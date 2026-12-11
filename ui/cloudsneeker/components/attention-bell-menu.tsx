"use client";

import { BellRing, ChevronRight } from "lucide-react";
import Link from "next/link";

import type { AttentionItem } from "@/cloudsneeker/lib/attention";
import { Button } from "@/components/shadcn";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/shadcn/dropdown";

export const AttentionBellMenu = ({ items }: { items: AttentionItem[] }) => (
  <DropdownMenu>
    <DropdownMenuTrigger asChild>
      <Button
        variant="ghost"
        size="icon-sm"
        className="relative"
        aria-label={
          items.length > 0
            ? `${items.length} ${items.length === 1 ? "thing needs" : "things need"} attention`
            : "Nothing needs attention"
        }
      >
        <BellRing className="size-5" />
        {items.length > 0 ? (
          <span className="bg-button-primary text-text-neutral-primary absolute -top-0.5 -right-0.5 flex size-4 items-center justify-center rounded-full text-[10px] font-semibold">
            {items.length}
          </span>
        ) : null}
      </Button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" className="w-80 p-2">
      <p className="text-text-neutral-primary px-2 pt-1 pb-2 text-sm font-semibold">
        Needs attention
      </p>
      {items.length === 0 ? (
        <p className="text-text-neutral-secondary px-2 pb-2 text-sm">
          Nothing needs attention right now.
        </p>
      ) : (
        items.map((item) => (
          <DropdownMenuItem key={item.id} asChild>
            <Link
              href={item.href}
              className="flex items-center justify-between gap-2"
            >
              <span>{item.title}</span>
              <ChevronRight aria-hidden="true" className="size-4" />
            </Link>
          </DropdownMenuItem>
        ))
      )}
    </DropdownMenuContent>
  </DropdownMenu>
);
