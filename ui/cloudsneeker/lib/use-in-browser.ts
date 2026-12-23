import { useSyncExternalStore } from "react";

const subscribe = () => () => {};

/**
 * False during server rendering and hydration, true after. Gate text that
 * depends on the viewer's time zone or locale with it: the server does not
 * know either, so printing it during SSR makes React warn that the server
 * and browser HTML differ.
 */
export const useInBrowser = (): boolean =>
  useSyncExternalStore(
    subscribe,
    () => true,
    () => false,
  );
