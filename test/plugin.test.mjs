import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";

const storage = new Map();
const fetchLog = [];
let fetchHandler;
globalThis.host = {
  t: (text) => text,
  storage: {
    get: (key) => storage.get(key),
    remove: (key) => storage.delete(key),
  },
};
globalThis.fetch = async (url) => {
  const { pathname, searchParams } = new URL(url);
  fetchLog.push({ pathname, query: Object.fromEntries(searchParams) });
  return { ok: true, headers: { getSetCookie: () => [] }, json: fetchHandler };
};
const plugin = await import("../index.js");

function signInAs() {
  storage.set("account", { id: "1001" });
  storage.set("cookies", { MUSIC_U: "test" });
}

describe("followed artists", () => {
  beforeEach(async () => {
    await plugin.signOut();
    fetchLog.length = 0;
    signInAs();
  });

  it("uses the host page size and marks subscriptions as followed", async () => {
    fetchHandler = async () => ({ code: 200, data: [{ id: 42, name: "Artist" }], hasMore: true });
    const page = await plugin.followedArtists({ offset: 25, limit: 25 });
    assert.equal(fetchLog[0].pathname, "/api/artist/sublist");
    assert.deepEqual(fetchLog[0].query, { offset: "25", limit: "25", total: "true" });
    assert.equal(page.more, true);
    assert.equal(page.artists[0].id, "42");
    assert.equal(page.artists[0].following, true);
  });

  it("keeps the legacy library page size and stops on an empty list", async () => {
    fetchHandler = async () => ({ code: 200, data: [], hasMore: false });
    assert.deepEqual(await plugin.library({ kind: "artists", offset: 100 }), { artists: [], more: false });
    assert.equal(fetchLog[0].query.limit, "100");
    assert.equal(fetchLog[0].query.offset, "100");
  });

  it("returns an empty page without fetching when signed out", async () => {
    await plugin.signOut();
    fetchLog.length = 0;
    assert.deepEqual(await plugin.followedArtists(), { artists: [], more: false });
    assert.equal(fetchLog.length, 0);
  });
});
