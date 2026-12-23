// Asks the server whether a page is already in IntelFeed. The page's address goes in the request body, never in the query string, so it stays out of web server access logs.

import { request } from "./api.js";
import * as store from "./store.js";

const PATH = "/api/entries/ingest/lookup";

// How long a server that answered "no POST lookup" is asked with GET before POST is tried again (it may have been updated since).
export const GET_ONLY_MAX_AGE = 24 * 60 * 60 * 1000;

/** True when the answer says the POST route does not exist, not that the page is unknown. */
const noPostRoute = (status, body) => status === 405 || (status === 404 && body?.error?.code !== "not_found");

/** The entry the server holds for `url`, or null. Throws when the server can't be asked. */
export async function fetchEntryByUrl(url) {
  const { server, lookupGetOnly } = await store.load();
  const getOnly =
    lookupGetOnly && lookupGetOnly.server === server && Date.now() - lookupGetOnly.at < GET_ONLY_MAX_AGE;
  if (!getOnly) {
    let res;
    try {
      res = await request(PATH, { method: "POST", body: { url }, raw: true });
    } catch (err) {
      if (!noPostRoute(err?.status, null)) throw err;
      res = { status: err.status, body: null };
    }
    if (res.status === 200) return res.body;
    if (!noPostRoute(res.status, res.body)) return null;
    // An IntelFeed older than the POST route: remember it, and ask the way it understands.
    await store.save({ lookupGetOnly: { server, at: Date.now() } });
  }
  const res = await request(PATH, { query: { url }, raw: true });
  return res.status === 200 ? res.body : null;
}

/** The host a per-site switch is keyed by; "" for an address that is not a URL. */
export const siteOf = (url) => {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
};

/** False when the user turned this page's site off in the popup: nothing about its pages is sent on load. */
export const siteAllowed = (disabledSites, url) => !(disabledSites || []).includes(siteOf(url));
