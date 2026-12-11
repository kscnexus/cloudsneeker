import Link from "next/link";

import { fetchFeeds } from "@/actions/feeds";
import { BRAND } from "@/cloudsneeker/brand";
import { PRODUCT_ROUTE } from "@/cloudsneeker/routes";

import { SectionCard } from "./section-card";

const NEWS_LIMIT = 5;

/** Profile › What's new: release notes and product news (moved off the bell). */
export const WhatsNewCard = async () => {
  const feed = await fetchFeeds(NEWS_LIMIT).catch(() => null);
  const items = feed?.items ?? [];
  return (
    <SectionCard
      title="What's new"
      actions={
        <Link
          href={PRODUCT_ROUTE.RELEASE_NOTES}
          className="text-sm underline underline-offset-2"
        >
          Release notes
        </Link>
      }
    >
      {items.length === 0 ? (
        <p className="text-text-neutral-secondary text-sm">
          See the release notes for what changed in each update.
        </p>
      ) : (
        <ul className="flex flex-col gap-2 text-sm">
          {items.map((item) => (
            <li key={item.id}>
              <a
                href={item.link}
                target="_blank"
                rel="noopener noreferrer"
                className="underline underline-offset-2"
              >
                {item.title}
              </a>
            </li>
          ))}
        </ul>
      )}
    </SectionCard>
  );
};

/** Profile › About: build version (moved out of the sidebar). */
export const AboutCard = () => {
  const version = process.env.NEXT_PUBLIC_PROWLER_RELEASE_VERSION;
  return (
    <SectionCard title="About">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-text-neutral-secondary">Product</dt>
        <dd>{BRAND.name}</dd>
        <dt className="text-text-neutral-secondary">Version</dt>
        <dd className="font-mono">{version || "Unknown"}</dd>
      </dl>
    </SectionCard>
  );
};
