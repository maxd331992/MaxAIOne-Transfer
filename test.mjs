import { Miniflare } from "miniflare";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { randomBytes, createHash } from "node:crypto";
const pw = randomBytes(24).toString("hex");
const mf = new Miniflare({
  modules: true,
  scriptPath: "public/_worker.js",
  compatibilityDate: "2026-01-01",
  d1Databases: ["DB"],
  r2Buckets: ["FILES"],
  bindings: { ADMIN_PASSWORD: pw },
});
try {
  const db = await mf.getD1Database("DB");
  for (const stmt of readFileSync("schema.sql", "utf8").split(";"))
    if (stmt.trim()) await db.prepare(stmt).run();
  let cookie = "";
  const call = async (
    path,
    body,
    auth = false,
    method = body ? "POST" : "GET",
  ) => {
    const res = await mf.dispatchFetch("https://example.org/api/" + path, {
      method,
      headers: {
        Origin: "https://example.org",
        "X-Transfer": "1",
        cookie: auth ? cookie : "",
      },
      body: body
        ? Buffer.isBuffer(body)
          ? body
          : JSON.stringify(body)
        : undefined,
    });
    if (res.status >= 500)
      throw Error(path + " " + res.status + " " + (await res.text()));
    return res;
  };
  assert.equal((await call("rooms")).status, 401);
  let login = await call("login", { password: pw });
  assert.equal(login.status, 200);
  cookie = login.headers.get("set-cookie").split(";")[0];
  const room = async () =>
    "r/" +
    (await (await call("rooms", { name: "test", days: 7 }, true)).json()).token;
  const r = await room(),
    other = await room();
  let data = randomBytes(8388624),
    part = data.subarray(0, 8388608);
  const f = {
    name: "样本.mp4",
    size: data.length,
    id: randomBytes(20).toString("hex"),
    kind: "in",
    note: "test",
  };
  const p = r + "/" + f.id;
  assert.equal((await call(r + "/start", { ...f, kind: "out" })).status, 401);
  assert.equal((await call(r + "/start", f)).status, 200);
  assert.equal((await call(p + "/part?offset=0", part)).status, 200);
  const resumed = await (await call(r + "/start", f)).json();
  assert.equal(
    resumed.hashes[0],
    createHash("sha256").update(part).digest("hex"),
  );
  assert.equal(
    (
      await call(
        p + "/part?offset=" + resumed.offset,
        data.subarray(resumed.offset),
      )
    ).status,
    200,
  );
  assert.equal((await call(p + "/file")).status, 404);
  assert.deepEqual(
    Buffer.from(await (await call(p + "/file", null, true)).arrayBuffer()),
    data,
  );
  assert.equal((await (await call(r)).json()).files.length, 0);
  const out = {
    ...f,
    id: randomBytes(20).toString("hex"),
    kind: "out",
    size: 4,
  };
  assert.equal((await call(r + "/start", out, true)).status, 200);
  assert.equal(
    (await call(r + "/" + out.id + "/part?offset=0", Buffer.from("done"), true))
      .status,
    200,
  );
  assert.equal(await (await call(r + "/" + out.id + "/file")).text(), "done");
  assert.equal((await call(other + "/" + out.id + "/file")).status, 404);
  assert.equal((await call(r, { active: false }, true)).status, 200);
  assert.equal((await call(r + "/" + out.id + "/file")).status, 404);
  assert.equal((await call(p, {}, true, "DELETE")).status, 200);
  assert.equal((await call(p + "/file", null, true)).status, 404);
  console.log("PASS");
} finally {
  await mf.dispose();
}
