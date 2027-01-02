const chunk = 8388608,
  limit = 8 * 1024 ** 3;
const random = () => crypto.randomUUID().replaceAll("-", "");
const json = (data, status = 200, headers = {}) =>
  Response.json(data, { status, headers });
function requireValue(ok, message = "请求无效", status = 400) {
  if (!ok) throw json({ detail: message }, status);
}
const digest = async (bytes) =>
  Array.from(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
const encode = (s) => new TextEncoder().encode(s);
export default {
  async fetch(req, env) {
    let res;
    try {
      res = await serve(req, env);
    } catch (e) {
      res =
        e instanceof Response
          ? e
          : json({ detail: "服务暂不可用，请检查存储配置后重试" }, 503);
    }
    const reply = new Response(res.body, res);
    const h = reply.headers;
    h.set("X-Transfer-Version", "1.3");
    h.set("Cache-Control", "private, no-store");
    h.set("X-Frame-Options", "DENY");
    h.set("X-Content-Type-Options", "nosniff");
    h.set("Referrer-Policy", "no-referrer");
    h.set(
      "Content-Security-Policy",
      "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob:; media-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    );
    return reply;
  },
};
async function serve(req, env) {
  const url = new URL(req.url),
    path = url.pathname,
    method = req.method,
    now = Math.floor(Date.now() / 1000);
  if (!path.startsWith("/api/")) {
    if (["/favicon.svg", "/favicon-32.png", "/apple-touch-icon.png", "/app.apk", "/logo.webp"].includes(path))
      return env.ASSETS.fetch(req);
    if (!["/", "/admin", "/admin/"].includes(path))
      return new Response("Not found", { status: 404 });
    if (path === "/admin/")
      return Response.redirect(url.origin + "/admin", 302);
    return env.ASSETS.fetch(new Request(url.origin + "/", { method: "GET" }));
  }
  // Only accept a single, correctly typed resource if the dashboard label has stray spaces.
  function resource(name) {
    if (env[name] != null) return env[name];
    const matches = Object.keys(env).filter(k => k.trim() === name);
    return matches.length === 1 ? env[matches[0]] : undefined;
  }
  const DB = resource("DB"), FILES = resource("FILES");
  const { ADMIN_PASSWORD } = env;
  const errors = [];
  if (typeof DB?.prepare !== "function") errors.push("D1 绑定 DB 未生效");
  if (typeof FILES?.put !== "function" || typeof FILES?.createMultipartUpload !== "function")
    errors.push("R2 绑定 FILES 未生效");
  if (typeof ADMIN_PASSWORD !== "string" || !ADMIN_PASSWORD)
    errors.push("缺少管理密码 ADMIN_PASSWORD");
  else if (Array.from(ADMIN_PASSWORD).length < 11)
    errors.push("ADMIN_PASSWORD 长度不足，至少需要 11 个字符");
  if (errors.length) {
    const detail = path === "/api/rooms" && method === "GET"
      ? errors.join("；") + "。请检查 Cloudflare Pages 的 Production 配置，保存后重新部署。"
      : "服务配置尚未完成，请联系管理员。";
    return json({detail},503);
  }
  const q = (sql, ...values) => DB.prepare(sql).bind(...values);
  const post = method === "POST",
    read = method === "GET";
  let b = {},
    dataBytes;
  if (!read) {
    requireValue(
      req.headers.get("X-Transfer") === "1" &&
        req.headers.get("Origin") === url.origin,
      "仅支持同站请求",
      403,
    );
    const max = path.endsWith("/part") ? chunk : 16384;
    const len = Number(req.headers.get("content-length") ?? 0);
    requireValue(
      len >= 0 && len <= (path.endsWith("/part") ? chunk : 16384),
      "请求大小错误",
      413,
    );
    let total = 0;
    const buffers = [];
    if (req.body)
      for await (const block of req.body) {
        total += block.byteLength;
        requireValue(total <= max, "请求过大", 413);
        buffers.push(block);
      }
    dataBytes = await new Blob(buffers).arrayBuffer();
    if (!path.endsWith("/part"))
      b = JSON.parse(new TextDecoder().decode(dataBytes) || "{}");
  }
  const sid = req.headers
    .get("cookie")
    ?.match(/(?:^|; *)mx_session=([a-f0-9]{32})(?:;|$)/)?.[1];
  const key = sid ? await digest(encode(sid + ADMIN_PASSWORD)) : "";
  const admin = !!(
    key &&
    (await q(
      "SELECT id FROM sessions WHERE id=? AND expiry>?",
      key,
      now,
    ).first())
  );
  const manager = () => requireValue(admin, "请登录管理后台", 401);
  if (post && path === "/api/login") {
    // Create on demand so existing D1 deployments need no manual migration.
    await q(`CREATE TABLE IF NOT EXISTS login_limits (
      client TEXT PRIMARY KEY, failures INTEGER NOT NULL, until_ts INTEGER NOT NULL
    )`).run();
    const client = await digest(encode(req.headers.get("CF-Connecting-IP") || "unknown"));
    const blocked = until => json(
      {detail: "连续输错 5 次，请在 " + Math.ceil((until-now)/60) + " 分钟后再试。"},
      429, {"Retry-After": String(until-now)}
    );
    const row = await q("SELECT until_ts FROM login_limits WHERE client=? AND failures>=5 AND until_ts>?",client,now).first();
    if (row) return blocked(row.until_ts);
    const correct = typeof b?.password === "string" && crypto.subtle.timingSafeEqual(
      await crypto.subtle.digest("SHA-256", encode(b.password)),
      await crypto.subtle.digest("SHA-256", encode(ADMIN_PASSWORD))
    );
    if (!correct) {
      const attempt = await q(`INSERT INTO login_limits VALUES(?,1,?)
        ON CONFLICT(client) DO UPDATE SET
          failures=CASE WHEN until_ts<=? THEN 1 ELSE failures+1 END,
          until_ts=CASE WHEN until_ts<=? OR failures=4 THEN excluded.until_ts ELSE until_ts END
        RETURNING failures,until_ts`,client,now+900,now,now).first();
      if (attempt.failures>=5) return blocked(attempt.until_ts);
      return json({detail:"密码错误，请重新输入。"},401);
    }
    const id = random();
    await DB.batch([
      q("DELETE FROM login_limits WHERE client=? OR until_ts<=?",client,now),
      q("DELETE FROM sessions WHERE expiry<=?", now),
      q(
        "INSERT INTO sessions VALUES(?,?)",
        await digest(encode(id + ADMIN_PASSWORD)),
        now + 43200,
      ),
    ]);
    return json({ ok: true }, 200, {
      "Set-Cookie":
        "mx_session=" +
        id +
        "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=43200",
    });
  }
  if (post && path === "/api/logout") {
    if (key) await q("DELETE FROM sessions WHERE id=?", key).run();
    return json({ ok: true }, 200, {
      "Set-Cookie":
        "mx_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    });
  }
  const expiry = () => {
    requireValue(Number.isInteger(b.days) && b.days >= 1 && b.days <= 365);
    return now + b.days * 86400;
  };
  if (path === "/api/rooms") {
    manager();
    if (post) {
      const token = random();
      requireValue(
        typeof b.name === "string" && b.name.trim() && b.name.length <= 64,
      );
      await q(
        "INSERT INTO rooms(token,name,expiry) VALUES(?,?,?)",
        token,
        b.name.trim(),
        expiry(),
      ).run();
      return json({ token });
    }
    requireValue(read);
    return json(
      (
        await q(`SELECT r.*,count(f.id) as count,coalesce(sum(f.size),0) as bytes,
   count(case when f.done=0 then 1 end) as pending,count(case when f.done=1 and f.kind='out' then 1 end) as delivered
   FROM rooms r LEFT JOIN files f ON f.room=r.token GROUP BY r.token ORDER BY r.rowid DESC`).all()
      ).results,
    );
  }
  const match = path.match(
    /^\/api\/r\/([a-f0-9]{32})(?:\/(start|[a-f0-9]{40})(?:\/(part|file))?)?$/,
  );
  requireValue(match, "无效链接", 404);
  const [, token, id, action] = match;
  const room = await q("SELECT * FROM rooms WHERE token=?", token).first();
  const full = admin && !url.searchParams.has("guest");
  requireValue(
    room && (full || (room.active && room.expiry > now)),
    "链接已失效，请联系 MaxAI One",
    404,
  );
  if (!id) {
    if (method === "DELETE") {
      manager();
      requireValue(
        !(room.active && room.expiry > now),
        "项目仍在使用中，只能删除已失效项目",
        400,
      );
      const files = (
        await q("SELECT id,upload FROM files WHERE room=?", token).all()
      ).results;
      for (const f of files) {
        const object = "transfer/" + token + "/" + f.id;
        if (f.upload)
          try {
            await FILES.resumeMultipartUpload(object, f.upload).abort();
          } catch {}
        await FILES.delete(object);
      }
      await q("DELETE FROM files WHERE room=?", token).run();
      await q("DELETE FROM rooms WHERE token=?", token).run();
      return json({ ok: true });
    }
    if (post) {
      manager();
      requireValue(typeof b.active === "boolean");
      await q(
        "UPDATE rooms SET active=?,expiry=? WHERE token=?",
        +b.active,
        b.days ? expiry() : room.expiry,
        token,
      ).run();
      return json({ ok: true });
    }
    requireValue(read);
    room.files = (
      await q(
        "SELECT id,name,size,kind,note,created,done FROM files WHERE room=? AND (? OR (kind='out' AND done=1)) ORDER BY rowid DESC",
        token,
        +full,
      ).all()
    ).results;
    if (full)
      room.used = await q(
        "SELECT coalesce(sum(size),0) AS total FROM files",
      ).first("total");
    return json(room);
  }
  const lookup = (code) =>
    q("SELECT * FROM files WHERE id=? AND room=?", code, token).first();
  if (id === "start") {
    requireValue(
      post &&
        !action &&
        typeof b.id === "string" &&
        /^[a-f0-9]{40}$/.test(b.id) &&
        ["in", "out"].includes(b.kind),
    );
    if (b.kind === "out") manager();
    requireValue(
      Number.isInteger(b.size) &&
        b.size > 0 &&
        b.size <= 2 ** 31 &&
        typeof b.note === "string" &&
        b.note.length <= 1000,
    );
    requireValue(
      typeof b.name === "string" &&
        b.name.length <= 180 &&
        !/[\/\\\x00-\x1f\u202a-\u202e]/.test(b.name) &&
        /\.(jpg|jpeg|png|heic|heif|webp|gif|avif|tif|tiff|bmp|dng|cr2|nef|arw|raf|mov|mp4|m4v|webm|avi|mkv|mpg|mpeg|pdf|ai|psd|eps|svg|zip|doc|docx|ppt|pptx|txt|mp3|m4a|wav|aac|apk)$/i.test(
          b.name,
        ),
      "不支持该文件名或格式",
    );
    await q(
      `INSERT OR IGNORE INTO files(id,room,name,size,kind,note,created)
  SELECT ?,?,?,?,?,?,? WHERE (SELECT coalesce(sum(size),0) FROM files)+?<=? AND (SELECT count(*) FROM files WHERE room=?)<500`,
      b.id,
      token,
      b.name,
      b.size,
      b.kind,
      b.note,
      now,
      b.size,
      limit,
      token,
    ).run();
    const f = await lookup(b.id);
    requireValue(
      f && f.kind === b.kind && f.name === b.name && f.size === b.size,
      "容量不足、项目文件数达上限或编号冲突",
      409,
    );
    if (!f.done)
      await q(
        "UPDATE files SET note=? WHERE id=? AND done=0",
        b.note,
        b.id,
      ).run();
    return json({
      offset: f.pos,
      hashes: JSON.parse(f.parts).map((x) => x.hash),
      done: !!f.done,
    });
  }
  const f = await lookup(id),
    object = "transfer/" + token + "/" + id;
  requireValue(f, "找不到文件", 404);
  if (action === "file" && read) {
    requireValue(f.done && (f.kind === "out" || admin), "文件不可用", 404);
    const obj = await FILES.get(object, { range: req.headers });
    requireValue(obj, "文件不可用", 404);
    const type =
      url.searchParams.has("preview") &&
      {
        png: "image/png",
        jpg: "image/jpeg",
        jpeg: "image/jpeg",
        gif: "image/gif",
        webp: "image/webp",
        mp4: "video/mp4",
        webm: "video/webm",
      }[f.name.split(".").pop().toLowerCase()];
    const headers = {
      "Content-Type": type || "application/octet-stream",
      "Content-Disposition":
        (type ? "inline" : "attachment") +
        '; filename="' +
        f.name.replace(/[^\x20-\x7E]/g, "_").replaceAll('"', "'") +
        '"' +
        "; filename*=UTF-8''" +
        encodeURIComponent(f.name).replaceAll("'", "%27"),
      "Accept-Ranges": "bytes",
    };
    const range = obj.range;
    if (range && range.length && range.offset != null)
      headers["Content-Range"] =
        "bytes " +
        range.offset +
        "-" +
        (range.offset + range.length - 1) +
        "/" +
        obj.size;
    return new Response(obj.body, {
      headers,
      status: headers["Content-Range"] ? 206 : 200,
    });
  }
  const removing = !action && method === "DELETE";
  if (removing || f.kind === "out") manager();
  requireValue(
    removing ||
      (post &&
        action === "part" &&
        !f.done &&
        Number(url.searchParams.get("offset")) === f.pos &&
        dataBytes.byteLength === Math.min(chunk, f.size - f.pos)),
    "请刷新后续传",
    409,
  );
  const lock = now + 180;
  const locked = await q(
    "UPDATE files SET lockUntil=? WHERE id=? AND pos=? AND lockUntil<=?",
    lock,
    id,
    f.pos,
    now,
  ).run();
  requireValue(locked.meta.changes, "文件正在处理中，请稍后重试", 409);
  try {
    if (removing) {
      if (f.upload) await FILES.resumeMultipartUpload(object, f.upload).abort();
      await FILES.delete(object);
      await q("DELETE FROM files WHERE id=?", id).run();
      return json({ ok: true });
    }
    const data = dataBytes,
      pos = f.pos + data.byteLength;
    const parts = JSON.parse(f.parts);
    if (f.size <= chunk) await FILES.put(object, data);
    else {
      const up = f.upload
        ? FILES.resumeMultipartUpload(object, f.upload)
        : await FILES.createMultipartUpload(object);
      if (!f.upload)
        await q("UPDATE files SET upload=? WHERE id=?", up.uploadId, id).run();
      const part = await up.uploadPart(parts.length + 1, data);
      parts.push({
        partNumber: part.partNumber,
        etag: part.etag,
        hash: await digest(data),
      });
      if (pos === f.size)
        await up.complete(
          parts.map(({ etag, partNumber }) => ({ etag, partNumber })),
        );
    }
    const done = pos === f.size;
    await q(
      "UPDATE files SET pos=?,done=?,parts=?,upload=CASE WHEN ? THEN NULL ELSE upload END WHERE id=?",
      pos,
      +done,
      done ? "[]" : JSON.stringify(parts),
      +done,
      id,
    ).run();
    return json({ offset: pos, done });
  } finally {
    await q(
      "UPDATE files SET lockUntil=0 WHERE id=? AND lockUntil=?",
      id,
      lock,
    ).run();
  }
}
