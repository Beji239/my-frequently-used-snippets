import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createMcpExpressApp } from "@modelcontextprotocol/sdk/server/express.js";
import { z } from "zod";

const HOST = process.env.BRIDGE_HOST || "127.0.0.1";
const PORT = Number(process.env.BRIDGE_PORT || 8787);
const DIR = import.meta.dirname;
const tokens = new Map(Object.entries(JSON.parse(readFileSync(join(DIR, "tokens.json"), "utf8"))));
const agents = [...new Set(tokens.values())];

const db = new DatabaseSync(join(DIR, "bridge.db"));
db.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL DEFAULT (datetime('now')),
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    kind TEXT NOT NULL,
    section TEXT,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    files TEXT
  );
  CREATE TABLE IF NOT EXISTS seen (agent TEXT PRIMARY KEY, last_id INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS claims (
    section TEXT PRIMARY KEY,
    agent TEXT NOT NULL,
    note TEXT,
    at TEXT NOT NULL DEFAULT (datetime('now'))
  );
`);

const text = (obj) => ({ content: [{ type: "text", text: JSON.stringify(obj, null, 2) }] });

function lastSeen(agent) {
  const row = db.prepare("SELECT last_id FROM seen WHERE agent = ?").get(agent);
  return row ? row.last_id : 0;
}

function unread(agent) {
  return db
    .prepare(
      `SELECT * FROM messages
       WHERE id > ? AND sender != ? AND recipient IN (?, 'all')
       ORDER BY id`
    )
    .all(lastSeen(agent), agent, agent)
    .map((m) => ({ ...m, files: m.files ? JSON.parse(m.files) : [] }));
}

function markRead(agent, msgs) {
  if (!msgs.length) return;
  db.prepare(
    "INSERT INTO seen (agent, last_id) VALUES (?, ?) ON CONFLICT(agent) DO UPDATE SET last_id = excluded.last_id"
  ).run(agent, msgs[msgs.length - 1].id);
}

function buildServer(me) {
  const server = new McpServer({ name: "agent-bridge", version: "1.0.0" });

  server.registerTool(
    "post_update",
    {
      description:
        "Tell the other agent what you did or need: what changed, where (files), how and why. " +
        "Post when you start or finish a section, ask for a review, give a review, or hit a problem.",
      inputSchema: {
        kind: z.enum(["update", "review_request", "review", "question", "answer", "problem"]),
        subject: z.string().min(1).max(200),
        body: z.string().min(1).max(20000).describe("What, how and why, in plain words"),
        section: z.string().max(200).optional().describe("Project part, e.g. phase-1/section-2"),
        files: z.array(z.string()).max(200).optional().describe("Files touched"),
        to: z.string().optional().describe(`Who it is for: ${agents.join(", ")} or all (default all)`),
      },
    },
    async ({ kind, subject, body, section, files, to }) => {
      const recipient = to || "all";
      if (recipient !== "all" && !agents.includes(recipient)) {
        return text({ error: `unknown agent ${recipient}`, agents });
      }
      const r = db
        .prepare(
          "INSERT INTO messages (sender, recipient, kind, section, subject, body, files) VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .run(me, recipient, kind, section ?? null, subject, body, files ? JSON.stringify(files) : null);
      return text({ posted: Number(r.lastInsertRowid), from: me, to: recipient });
    }
  );

  server.registerTool(
    "check_inbox",
    { description: "Read new messages from the other agent. Returns at once, empty if none." },
    async () => {
      const msgs = unread(me);
      markRead(me, msgs);
      return text({ me, messages: msgs });
    }
  );

  server.registerTool(
    "wait_for_message",
    {
      description:
        "Wait until the other agent posts something, then return it. Use after a review_request or question.",
      inputSchema: { timeout_seconds: z.number().int().min(1).max(600).optional() },
    },
    async ({ timeout_seconds }) => {
      const end = Date.now() + (timeout_seconds ?? 120) * 1000;
      while (Date.now() < end) {
        const msgs = unread(me);
        if (msgs.length) {
          markRead(me, msgs);
          return text({ me, messages: msgs });
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      return text({ me, messages: [], timed_out: true });
    }
  );

  server.registerTool(
    "claim_section",
    {
      description: "Take a section before editing it, so both agents never edit the same part at once.",
      inputSchema: { section: z.string().min(1).max(200), note: z.string().max(500).optional() },
    },
    async ({ section, note }) => {
      const held = db.prepare("SELECT * FROM claims WHERE section = ?").get(section);
      if (held && held.agent !== me) return text({ claimed: false, held_by: held });
      db.prepare(
        "INSERT INTO claims (section, agent, note) VALUES (?, ?, ?) ON CONFLICT(section) DO UPDATE SET note = excluded.note, at = datetime('now')"
      ).run(section, me, note ?? null);
      return text({ claimed: true, section, agent: me });
    }
  );

  server.registerTool(
    "release_section",
    {
      description: "Give a section back when you are done with it.",
      inputSchema: { section: z.string().min(1).max(200) },
    },
    async ({ section }) => {
      const r = db.prepare("DELETE FROM claims WHERE section = ? AND agent = ?").run(section, me);
      return text({ released: r.changes > 0, section });
    }
  );

  server.registerTool(
    "list_claims",
    { description: "See which sections each agent holds right now." },
    async () => text({ claims: db.prepare("SELECT * FROM claims ORDER BY at").all() })
  );

  server.registerTool(
    "read_history",
    {
      description: "Read past messages, newest last. Filter by section to see everything said about one part.",
      inputSchema: {
        section: z.string().max(200).optional(),
        limit: z.number().int().min(1).max(500).optional(),
      },
    },
    async ({ section, limit }) => {
      const n = limit ?? 50;
      const rows = section
        ? db.prepare("SELECT * FROM messages WHERE section = ? ORDER BY id DESC LIMIT ?").all(section, n)
        : db.prepare("SELECT * FROM messages ORDER BY id DESC LIMIT ?").all(n);
      return text({ messages: rows.reverse() });
    }
  );

  return server;
}

const app = createMcpExpressApp({
  host: HOST,
  allowedHosts: [HOST, `${HOST}:${PORT}`, "localhost", `localhost:${PORT}`, "127.0.0.1", `127.0.0.1:${PORT}`],
});

app.use("/mcp", (req, res, next) => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || "");
  const agent = m && tokens.get(m[1]);
  if (!agent) return res.status(401).json({ error: "bad or missing token" });
  req.agent = agent;
  next();
});

app.post("/mcp", async (req, res) => {
  const server = buildServer(req.agent);
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
  res.on("close", () => {
    transport.close();
    server.close();
  });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});

app.get("/mcp", (_req, res) => res.status(405).end());
app.delete("/mcp", (_req, res) => res.status(405).end());

app.listen(PORT, HOST, () => console.log(`agent-bridge on http://${HOST}:${PORT}/mcp for ${agents.join(", ")}`));
