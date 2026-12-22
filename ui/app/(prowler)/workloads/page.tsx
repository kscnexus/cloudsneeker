import { redirect } from "next/navigation";

// cloudsneeker-hook: the upstream page is a placeholder with no inventory;
// Resources lists the same assets.
export default function Workloads() {
  redirect("/resources");
}
