require("dotenv").config();
const express = require("express");
const http = require("http");
const cors = require("cors");
const { Server } = require("socket.io");

const PORT = process.env.PORT || 8080;
const AGENT_TOKEN = process.env.AGENT_TOKEN || "dev-token";
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";

const app = express();
app.use(cors({ origin: CLIENT_ORIGIN }));
app.use(express.json({ limit: "1mb" }));

const server = http.createServer(app);
const io = new Server(server, { cors: { origin: CLIENT_ORIGIN } });

// In-memory state (we'll move this to PostgreSQL later)
let latestStats = null;
const routes = new Map(); // domain -> latest route

// Middleware: runs before the route handler, rejects bad tokens
function requireAgentToken(req, res, next) {
  if (req.get("X-Agent-Token") !== AGENT_TOKEN) {
    return res.status(401).json({ error: "Bad agent token" });
  }
  next();
}

// Agent -> server
app.post("/api/ingest/stats", requireAgentToken, (req, res) => {
  latestStats = req.body;
  io.emit("stats", latestStats); // push to every connected dashboard
  res.sendStatus(200);
});

app.post("/api/ingest/route", requireAgentToken, (req, res) => {
  const route = req.body;
  if (!route || typeof route.domain !== "string" || !Array.isArray(route.hops)) {
    return res.status(400).json({ error: "Invalid route payload" });
  }
  routes.set(route.domain, route);
  io.emit("route", route);
  res.sendStatus(200);
});

// Dashboard -> server (initial load)
app.get("/api/hops", (req, res) => res.json([...routes.values()]));
app.get("/api/health", (req, res) => res.json({ ok: true }));

// When a dashboard connects, catch it up immediately
io.on("connection", (socket) => {
  console.log("dashboard connected:", socket.id);
  if (latestStats) socket.emit("stats", latestStats);
  socket.emit("routes", [...routes.values()]);
});

server.listen(PORT, () => console.log(`NetWatch backend on http://localhost:${PORT}`));