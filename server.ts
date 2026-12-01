import "dotenv/config";
import express from "express";
import { createServer as createViteServer } from "vite";
import path from "path";
import { GoogleGenAI, ThinkingLevel, Type } from "@google/genai";
import { requireAuth, AuthRequest } from "./src/middleware/auth.ts";
import {
  hashPassword,
  signSessionToken,
  verifyPassword,
} from "./src/lib/authCrypto.ts";
import {
  clearPredictions,
  clearReports,
  createAlert,
  createBlockedIp,
  createDatasetRecord,
  createPasswordUser,
  createPrediction,
  createReport,
  deleteAlert,
  deleteBlockedIp,
  deleteDatasetRecord,
  findUserByUsername,
  getOrCreateUserSettings,
  getUserOverviewStats,
  listAlerts,
  listBlockedIps,
  listDatasets,
  listPredictions,
  listReports,
  updateAlert,
  updateBlockedIpStatus,
  updateUserSettings,
} from "./src/db/repository.ts";

const GEMINI_MODEL = "gemini-4-hydrogen";
const FALLBACK_GEMINI_MODEL = "gemini-3.1-flash-lite";

function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) {
    const err = new Error(
      "GEMINI_API_KEY is not configured. Check Settings > Secrets."
    );
    (err as Error & { status?: number }).status = 500;
    throw err;
  }

  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        "User-Agent": "aistudio-build",
      },
    },
  });
}

function parseGeminiError(err: unknown): { status: number; message: string } {
  const errorObj = err as { status?: number; message?: string };
  let status =
    typeof errorObj?.status === "number" &&
    errorObj.status >= 400 &&
    errorObj.status < 600
      ? errorObj.status
      : 500;
  let message =
    errorObj?.message || "Failed to process Gemini API request on the server.";

  if (message.startsWith("{")) {
    try {
      const parsed = JSON.parse(message);
      const inner = parsed?.error ?? parsed;
      if (
        typeof inner?.code === "number" &&
        inner.code >= 400 &&
        inner.code < 600
      ) {
        status = inner.code;
      }
      if (typeof inner?.message === "string" && inner.message.trim()) {
        message = inner.message.trim();
      }
    } catch {
      // Keep original message
    }
  }

  return { status, message };
}

function isTransientServerStatus(status: number, message: string): boolean {
  if (status === 500 || status === 502 || status === 503 || status === 504) {
    return true;
  }
  return message.toUpperCase().includes("UNAVAILABLE");
}

function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  label: string
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${ms}ms`);
      (err as Error & { status?: number }).status = 504;
      reject(err);
    }, ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

function shouldTryFallbackModel(status: number, message: string): boolean {
  if (status === 429 || status === 503 || status === 504) {
    return true;
  }
  const upper = message.toUpperCase();
  return (
    upper.includes("UNAVAILABLE") ||
    upper.includes("RESOURCE_EXHAUSTED") ||
    upper.includes("TIMED OUT")
  );
}

async function withGeminiRetry<T>(
  fn: () => Promise<T>,
  maxAttempts = 2
): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err;
      const { status, message } = parseGeminiError(err);
      if (attempt < maxAttempts && isTransientServerStatus(status, message)) {
        const delayMs = 450 * attempt + Math.floor(Math.random() * 150);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

async function generateWithFallback(
  ai: GoogleGenAI,
  request: Omit<Parameters<GoogleGenAI["models"]["generateContent"]>[0], "model">
) {
  try {
    return await withTimeout(
      ai.models.generateContent({
        ...request,
        model: GEMINI_MODEL,
        config: {
          ...request.config,
          thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        },
      }),
      7000,
      GEMINI_MODEL
    );
  } catch (err) {
    const { status, message } = parseGeminiError(err);
    if (shouldTryFallbackModel(status, message)) {
      console.warn(
        `Primary model ${GEMINI_MODEL} returned ${status}; trying ${FALLBACK_GEMINI_MODEL}.`
      );
      return await withGeminiRetry(
        () =>
          withTimeout(
            ai.models.generateContent({
              ...request,
              model: FALLBACK_GEMINI_MODEL,
            }),
            8000,
            FALLBACK_GEMINI_MODEL
          ),
        3
      );
    }
    throw err;
  }
}

function handleGeminiError(res: express.Response, err: unknown) {
  const { status, message } = parseGeminiError(err);
  console.error("Gemini API error:", message);

  let userMessage = message;
  if (status === 429) {
    userMessage =
      "Gemini API quota limit reached for your current key. Wait briefly or add a billing-enabled API key in Settings > Secrets.";
  } else if (status === 403 || status === 400) {
    if (
      message.toUpperCase().includes("API_KEY") ||
      message.toUpperCase().includes("PERMISSION")
    ) {
      userMessage = `${message} Check your API key in Settings > Secrets.`;
    }
  }

  res.status(status).json({ error: userMessage });
}

function stripJsonFences(text: string): string {
  return text
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/```$/, "")
    .trim();
}

function extractTrafficMetadata(trafficData: string, defaultProtocol: string) {
  const ips = trafficData.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [];
  const protoMatch = trafficData.match(
    /\b(tcp|udp|icmp|http|https|dns|ftp|ssh)\b/i
  );
  return {
    source_ip: ips[0] || "192.168.1.100",
    dest_ip: ips[1] || "10.0.0.1",
    protocol: protoMatch ? protoMatch[1].toUpperCase() : defaultProtocol,
  };
}

function normalizeSeverity(val: unknown, isAttack: boolean): string {
  const allowed = ["Critical", "High", "Medium", "Low"];
  if (typeof val === "string") {
    const match = allowed.find(
      (s) => s.toLowerCase() === val.trim().toLowerCase()
    );
    if (match) return match;
  }
  return isAttack ? "High" : "Low";
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: "50mb" }));

  // Public health check
  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  // Public authentication routes (Username & Password)
  app.post("/api/auth/register", async (req, res) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== "string" || typeof password !== "string") {
      res.status(400).json({ error: "Username and password are required." });
      return;
    }

    const trimmedUsername = username.trim();
    if (
      trimmedUsername.length < 3 ||
      trimmedUsername.length > 32 ||
      !/^[a-zA-Z0-9_.-]+$/.test(trimmedUsername)
    ) {
      res.status(400).json({
        error:
          "Username must be 3-32 characters and use only letters, numbers, '.', '-', or '_'.",
      });
      return;
    }

    if (password.length < 6 || password.length > 128) {
      res
        .status(400)
        .json({ error: "Password must be between 6 and 128 characters." });
      return;
    }

    try {
      const existing = await findUserByUsername(trimmedUsername);
      if (existing) {
        res.status(409).json({
          error:
            "That username is already registered. Switch to Existing User to sign in.",
        });
        return;
      }

      const passwordHash = hashPassword(password);
      const created = await createPasswordUser(trimmedUsername, passwordHash);
      const token = signSessionToken({
        uid: created.uid,
        username: created.username || trimmedUsername.toLowerCase(),
      });

      res.json({
        token,
        user: {
          uid: created.uid,
          username: created.username || trimmedUsername.toLowerCase(),
        },
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to register account.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    const { username, password } = req.body ?? {};
    if (
      typeof username !== "string" ||
      typeof password !== "string" ||
      !username.trim() ||
      !password
    ) {
      res.status(400).json({ error: "Username and password are required." });
      return;
    }

    try {
      const user = await findUserByUsername(username);
      if (
        !user ||
        !user.passwordHash ||
        !verifyPassword(password, user.passwordHash)
      ) {
        res.status(401).json({ error: "Invalid username or password." });
        return;
      }

      const resolvedUsername = user.username || username.trim().toLowerCase();
      const token = signSessionToken({
        uid: user.uid,
        username: resolvedUsername,
      });

      res.json({
        token,
        user: {
          uid: user.uid,
          username: resolvedUsername,
        },
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to sign in.";
      res.status(500).json({ error: message });
    }
  });

  app.get("/api/auth/me", requireAuth, (req: AuthRequest, res) => {
    res.json({
      user: {
        uid: req.user!.uid,
        username: req.user!.username,
      },
    });
  });

  // Protected Overview & Settings routes
  app.get("/api/stats", requireAuth, async (req: AuthRequest, res) => {
    try {
      const stats = await getUserOverviewStats(req.user!.uid);
      res.json(stats);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load stats.";
      res.status(500).json({ error: message });
    }
  });

  app.get("/api/settings", requireAuth, async (req: AuthRequest, res) => {
    try {
      const userSettings = await getOrCreateUserSettings(req.user!.uid);
      res.json({
        confidenceThreshold: userSettings.confidenceThreshold,
        autoSavePredictions: userSettings.autoSavePredictions,
        autoCreateAlerts: userSettings.autoCreateAlerts,
        defaultProtocol: userSettings.defaultProtocol,
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load settings.";
      res.status(500).json({ error: message });
    }
  });

  app.put("/api/settings", requireAuth, async (req: AuthRequest, res) => {
    const {
      confidenceThreshold,
      autoSavePredictions,
      autoCreateAlerts,
      defaultProtocol,
    } = req.body ?? {};
    const validProtocols = ["TCP", "UDP", "ICMP", "HTTP", "DNS"];

    if (
      typeof confidenceThreshold !== "number" ||
      !Number.isFinite(confidenceThreshold) ||
      confidenceThreshold < 0.1 ||
      confidenceThreshold > 0.99 ||
      typeof autoSavePredictions !== "boolean" ||
      typeof defaultProtocol !== "string" ||
      !validProtocols.includes(defaultProtocol.toUpperCase())
    ) {
      res.status(400).json({ error: "Invalid settings payload." });
      return;
    }

    try {
      const updated = await updateUserSettings(req.user!.uid, {
        confidenceThreshold,
        autoSavePredictions,
        autoCreateAlerts:
          typeof autoCreateAlerts === "boolean" ? autoCreateAlerts : true,
        defaultProtocol: defaultProtocol.toUpperCase(),
      });
      res.json({
        confidenceThreshold: updated.confidenceThreshold,
        autoSavePredictions: updated.autoSavePredictions,
        autoCreateAlerts: updated.autoCreateAlerts,
        defaultProtocol: updated.defaultProtocol,
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to save settings.";
      res.status(500).json({ error: message });
    }
  });

  // Saved Datasets
  app.get("/api/datasets", requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listDatasets(req.user!.uid);
      res.json(
        rows.map((r) => ({
          id: r.id,
          name: r.name,
          rowCount: r.rowCount,
          colCount: r.colCount,
          classDistribution: JSON.parse(r.classDistributionJson || "[]"),
          featureImportance: JSON.parse(r.featureImportanceJson || "[]"),
          summary: r.summary ?? undefined,
          createdAt: r.createdAt,
        }))
      );
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load datasets.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/datasets", requireAuth, async (req: AuthRequest, res) => {
    const {
      name,
      rowCount,
      colCount,
      classDistribution,
      featureImportance,
      summary,
    } = req.body ?? {};
    if (
      typeof name !== "string" ||
      !name.trim() ||
      typeof rowCount !== "number" ||
      typeof colCount !== "number" ||
      !Array.isArray(classDistribution) ||
      !Array.isArray(featureImportance)
    ) {
      res.status(400).json({ error: "Invalid dataset payload." });
      return;
    }

    try {
      const saved = await createDatasetRecord(req.user!.uid, {
        name: name.trim(),
        rowCount,
        colCount,
        classDistributionJson: JSON.stringify(classDistribution),
        featureImportanceJson: JSON.stringify(featureImportance),
        summary: typeof summary === "string" ? summary : null,
      });
      res.json({
        id: saved.id,
        name: saved.name,
        rowCount: saved.rowCount,
        colCount: saved.colCount,
        classDistribution,
        featureImportance,
        summary: saved.summary ?? undefined,
        createdAt: saved.createdAt,
      });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to save dataset.";
      res.status(500).json({ error: message });
    }
  });

  app.delete("/api/datasets/:id", requireAuth, async (req: AuthRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: "Invalid dataset id." });
      return;
    }
    try {
      const deleted = await deleteDatasetRecord(req.user!.uid, id);
      res.json({ deleted });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to delete dataset.";
      res.status(500).json({ error: message });
    }
  });

  // Training Reports
  app.get("/api/reports", requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listReports(req.user!.uid);
      res.json(
        rows.map((r) => ({
          id: r.id,
          timestamp: r.timestamp,
          accuracy: r.accuracy,
          precision: r.precision,
          recall: r.recall,
          f1_score: r.f1Score,
          attack_count: r.attackCount,
          normal_count: r.normalCount,
          gan_samples_generated: r.ganSamplesGenerated,
          training_time: r.trainingTime,
          dataset_name: r.datasetName,
        }))
      );
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load reports.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/reports", requireAuth, async (req: AuthRequest, res) => {
    const {
      accuracy,
      precision,
      recall,
      f1_score,
      attack_count,
      normal_count,
      gan_samples_generated,
      training_time,
      dataset_name,
    } = req.body ?? {};

    if (
      typeof accuracy !== "number" ||
      typeof precision !== "number" ||
      typeof recall !== "number" ||
      typeof f1_score !== "number" ||
      typeof attack_count !== "number" ||
      typeof normal_count !== "number" ||
      typeof dataset_name !== "string" ||
      !dataset_name.trim()
    ) {
      res.status(400).json({ error: "Invalid report payload." });
      return;
    }

    try {
      const created = await createReport(req.user!.uid, {
        accuracy,
        precision,
        recall,
        f1Score: f1_score,
        attackCount: attack_count,
        normalCount: normal_count,
        ganSamplesGenerated:
          typeof gan_samples_generated === "number" ? gan_samples_generated : 0,
        trainingTime: typeof training_time === "number" ? training_time : 0,
        datasetName: dataset_name.trim(),
      });
      res.json({ id: created.id });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to save report.";
      res.status(500).json({ error: message });
    }
  });

  app.delete("/api/reports", requireAuth, async (req: AuthRequest, res) => {
    try {
      const deleted = await clearReports(req.user!.uid);
      res.json({ deleted });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to clear reports.";
      res.status(500).json({ error: message });
    }
  });

  // Predictions
  app.get("/api/predictions", requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listPredictions(req.user!.uid);
      res.json(
        rows.map((p) => ({
          id: p.id,
          timestamp: p.timestamp,
          source_ip: p.sourceIp,
          dest_ip: p.destIp,
          protocol: p.protocol,
          prediction: p.prediction as "Normal" | "Attack",
          confidence: p.confidence,
          attack_category: p.attackCategory,
          severity: p.severity,
          reason: p.reason,
        }))
      );
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load predictions.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/predictions", requireAuth, async (req: AuthRequest, res) => {
    const {
      source_ip,
      dest_ip,
      protocol,
      prediction,
      confidence,
      attack_category,
      severity,
      reason,
    } = req.body ?? {};

    if (
      typeof source_ip !== "string" ||
      typeof dest_ip !== "string" ||
      typeof protocol !== "string" ||
      (prediction !== "Attack" && prediction !== "Normal") ||
      typeof confidence !== "number"
    ) {
      res.status(400).json({ error: "Invalid prediction payload." });
      return;
    }

    try {
      const resolvedSeverity = normalizeSeverity(
        severity,
        prediction === "Attack"
      );
      const resolvedCategory =
        typeof attack_category === "string" && attack_category.trim()
          ? attack_category.trim()
          : prediction === "Attack"
          ? "Intrusion"
          : "Normal";

      const created = await createPrediction(req.user!.uid, {
        sourceIp: source_ip,
        destIp: dest_ip,
        protocol,
        prediction,
        confidence,
        attackCategory: resolvedCategory,
        severity: resolvedSeverity,
        reason: typeof reason === "string" ? reason : "",
      });

      const userSettings = await getOrCreateUserSettings(req.user!.uid);
      if (
        prediction === "Attack" &&
        userSettings.autoCreateAlerts &&
        confidence >= userSettings.confidenceThreshold
      ) {
        await createAlert(req.user!.uid, {
          predictionId: created.id,
          title: `${resolvedCategory} detected from ${source_ip}`,
          sourceIp: source_ip,
          protocol,
          attackCategory: resolvedCategory,
          severity: resolvedSeverity,
          notes: typeof reason === "string" ? reason : "",
        });
      }

      res.json({ id: created.id });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to save prediction.";
      res.status(500).json({ error: message });
    }
  });

  app.delete("/api/predictions", requireAuth, async (req: AuthRequest, res) => {
    try {
      const deleted = await clearPredictions(req.user!.uid);
      res.json({ deleted });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to clear predictions.";
      res.status(500).json({ error: message });
    }
  });

  // Incident Alerts Queue
  app.get("/api/alerts", requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listAlerts(req.user!.uid);
      res.json(rows);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load alerts.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/alerts", requireAuth, async (req: AuthRequest, res) => {
    const {
      predictionId,
      title,
      sourceIp,
      protocol,
      attackCategory,
      severity,
      notes,
    } = req.body ?? {};
    if (
      typeof title !== "string" ||
      !title.trim() ||
      typeof sourceIp !== "string" ||
      !sourceIp.trim() ||
      typeof protocol !== "string"
    ) {
      res.status(400).json({ error: "Invalid alert payload." });
      return;
    }

    try {
      const created = await createAlert(req.user!.uid, {
        predictionId: typeof predictionId === "number" ? predictionId : null,
        title: title.trim(),
        sourceIp: sourceIp.trim(),
        protocol: protocol.trim().toUpperCase(),
        attackCategory:
          typeof attackCategory === "string" && attackCategory.trim()
            ? attackCategory.trim()
            : "Intrusion",
        severity: normalizeSeverity(severity, true),
        notes: typeof notes === "string" ? notes : "",
      });
      res.json(created);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to create alert.";
      res.status(500).json({ error: message });
    }
  });

  app.patch("/api/alerts/:id", requireAuth, async (req: AuthRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: "Invalid alert id." });
      return;
    }
    const { status, notes, severity } = req.body ?? {};
    const validStatuses = ["Open", "Investigating", "Mitigated", "Dismissed"];
    if (status !== undefined && !validStatuses.includes(status)) {
      res.status(400).json({ error: "Invalid alert status." });
      return;
    }

    try {
      const updated = await updateAlert(req.user!.uid, id, {
        ...(status !== undefined ? { status } : {}),
        ...(typeof notes === "string" ? { notes } : {}),
        ...(typeof severity === "string"
          ? { severity: normalizeSeverity(severity, true) }
          : {}),
      });
      if (!updated) {
        res.status(404).json({ error: "Alert not found." });
        return;
      }
      res.json(updated);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to update alert.";
      res.status(500).json({ error: message });
    }
  });

  app.delete("/api/alerts/:id", requireAuth, async (req: AuthRequest, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ error: "Invalid alert id." });
      return;
    }
    try {
      const deleted = await deleteAlert(req.user!.uid, id);
      res.json({ deleted });
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to delete alert.";
      res.status(500).json({ error: message });
    }
  });

  // Firewall Blocklist / Watchlist Rules
  app.get("/api/blocked-ips", requireAuth, async (req: AuthRequest, res) => {
    try {
      const rows = await listBlockedIps(req.user!.uid);
      res.json(rows);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to load firewall rules.";
      res.status(500).json({ error: message });
    }
  });

  app.post("/api/blocked-ips", requireAuth, async (req: AuthRequest, res) => {
    const { ipAddress, reason, severity } = req.body ?? {};
    if (
      typeof ipAddress !== "string" ||
      !ipAddress.trim() ||
      typeof reason !== "string" ||
      !reason.trim()
    ) {
      res.status(400).json({ error: "IP address and reason are required." });
      return;
    }

    try {
      const rule = await createBlockedIp(req.user!.uid, {
        ipAddress: ipAddress.trim(),
        reason: reason.trim(),
        severity: normalizeSeverity(severity, true),
      });
      res.json(rule);
    } catch (err: unknown) {
      const message =
        err instanceof Error ? err.message : "Failed to block IP.";
      res.status(500).json({ error: message });
    }
  });

  app.patch(
    "/api/blocked-ips/:id",
    requireAuth,
    async (req: AuthRequest, res) => {
      const id = Number(req.params.id);
      const { status } = req.body ?? {};
      if (
        !Number.isInteger(id) ||
        id <= 0 ||
        (status !== "active" && status !== "released")
      ) {
        res.status(400).json({ error: "Invalid rule update payload." });
        return;
      }

      try {
        const updated = await updateBlockedIpStatus(req.user!.uid, id, status);
        if (!updated) {
          res.status(404).json({ error: "Firewall rule not found." });
          return;
        }
        res.json(updated);
      } catch (err: unknown) {
        const message =
          err instanceof Error ? err.message : "Failed to update rule.";
        res.status(500).json({ error: message });
      }
    }
  );

  app.delete(
    "/api/blocked-ips/:id",
    requireAuth,
    async (req: AuthRequest, res) => {
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) {
        res.status(400).json({ error: "Invalid rule id." });
        return;
      }
      try {
        const deleted = await deleteBlockedIp(req.user!.uid, id);
        res.json({ deleted });
      } catch (err: unknown) {
        const message =
          err instanceof Error ? err.message : "Failed to delete rule.";
        res.status(500).json({ error: message });
      }
    }
  );

  // Server-side Gemini API Routes
  app.post(
    "/api/gemini/analyze-dataset",
    requireAuth,
    async (req: AuthRequest, res) => {
      const { csvSnippet } = req.body ?? {};
      if (typeof csvSnippet !== "string" || !csvSnippet.trim()) {
        res.status(400).json({ error: "csvSnippet must be a non-empty string." });
        return;
      }

      try {
        const ai = getGeminiClient();
        const response = await generateWithFallback(ai, {
          contents: `Analyze this network traffic dataset snippet and provide statistical insights for an Intrusion Detection System. 
    Snippet: ${csvSnippet}
    
    Return a JSON object with:
    - rowCount (estimated total integer)
    - colCount (integer)
    - classDistribution (array of {name, value} where value is percentage 0-100)
    - featureImportance (array of {name, value} where value is 0-1)
    - summary (concise text description)`,
          config: {
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.OBJECT,
              required: [
                "rowCount",
                "colCount",
                "classDistribution",
                "featureImportance",
                "summary",
              ],
              properties: {
                rowCount: { type: Type.INTEGER },
                colCount: { type: Type.INTEGER },
                classDistribution: {
                  type: Type.ARRAY,
                  items: {
                    type: Type.OBJECT,
                    required: ["name", "value"],
                    properties: {
                      name: { type: Type.STRING },
                      value: { type: Type.NUMBER },
                    },
                  },
                },
                featureImportance: {
                  type: Type.ARRAY,
                  items: {
                    type: Type.OBJECT,
                    required: ["name", "value"],
                    properties: {
                      name: { type: Type.STRING },
                      value: { type: Type.NUMBER },
                    },
                  },
                },
                summary: { type: Type.STRING },
              },
            },
          },
        });

        const parsed = JSON.parse(stripJsonFences(response.text ?? "{}"));

        res.json({
          rowCount:
            typeof parsed?.rowCount === "number" &&
            Number.isFinite(parsed.rowCount)
              ? parsed.rowCount
              : 0,
          colCount:
            typeof parsed?.colCount === "number" &&
            Number.isFinite(parsed.colCount)
              ? parsed.colCount
              : 0,
          classDistribution: Array.isArray(parsed?.classDistribution)
            ? parsed.classDistribution
            : [],
          featureImportance: Array.isArray(parsed?.featureImportance)
            ? parsed.featureImportance
            : [],
          summary: typeof parsed?.summary === "string" ? parsed.summary : "",
        });
      } catch (err) {
        handleGeminiError(res, err);
      }
    }
  );

  app.post(
    "/api/gemini/simulate-training",
    requireAuth,
    async (req: AuthRequest, res) => {
      const { datasetSummary } = req.body ?? {};
      if (typeof datasetSummary !== "string" || !datasetSummary.trim()) {
        res
          .status(400)
          .json({ error: "datasetSummary must be a non-empty string." });
        return;
      }

      try {
        const ai = getGeminiClient();
        const response = await generateWithFallback(ai, {
          contents: `Simulate the training of a GAN-balanced XGBoost model for IDS based on this dataset summary: ${datasetSummary}.
    Provide realistic evaluation metrics.
    
    Return a JSON object with:
    - accuracy (0-1)
    - precision (0-1)
    - recall (0-1)
    - f1_score (0-1)
    - trainingTime (seconds)
    - ganSamplesGenerated (integer)`,
          config: {
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.OBJECT,
              required: [
                "accuracy",
                "precision",
                "recall",
                "f1_score",
                "trainingTime",
                "ganSamplesGenerated",
              ],
              properties: {
                accuracy: { type: Type.NUMBER },
                precision: { type: Type.NUMBER },
                recall: { type: Type.NUMBER },
                f1_score: { type: Type.NUMBER },
                trainingTime: { type: Type.NUMBER },
                ganSamplesGenerated: { type: Type.INTEGER },
              },
            },
          },
        });

        const parsed = JSON.parse(stripJsonFences(response.text ?? "{}"));

        res.json({
          accuracy: typeof parsed?.accuracy === "number" ? parsed.accuracy : 0,
          precision:
            typeof parsed?.precision === "number" ? parsed.precision : 0,
          recall: typeof parsed?.recall === "number" ? parsed.recall : 0,
          f1_score: typeof parsed?.f1_score === "number" ? parsed.f1_score : 0,
          trainingTime:
            typeof parsed?.trainingTime === "number" ? parsed.trainingTime : 0,
          ganSamplesGenerated:
            typeof parsed?.ganSamplesGenerated === "number"
              ? parsed.ganSamplesGenerated
              : 0,
        });
      } catch (err) {
        handleGeminiError(res, err);
      }
    }
  );

  app.post(
    "/api/gemini/predict-traffic",
    requireAuth,
    async (req: AuthRequest, res) => {
      const { trafficData } = req.body ?? {};
      if (typeof trafficData !== "string" || !trafficData.trim()) {
        res
          .status(400)
          .json({ error: "trafficData must be a non-empty string." });
        return;
      }

      try {
        const userSettings = await getOrCreateUserSettings(req.user!.uid);
        const extracted = extractTrafficMetadata(
          trafficData,
          userSettings.defaultProtocol
        );

        const ai = getGeminiClient();
        const response = await generateWithFallback(ai, {
          contents: `Predict if this network traffic is an 'Attack' or 'Normal'.
    Data: ${trafficData}
    
    Return a JSON object with:
    - prediction ('Attack' or 'Normal')
    - confidence (0-1)
    - attackCategory (e.g. 'Normal', 'DoS', 'Exploits', 'Generic', 'Fuzzers', 'Reconnaissance', 'PortScan', 'BruteForce')
    - severity ('Critical', 'High', 'Medium', or 'Low')
    - reason (short text)`,
          config: {
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.OBJECT,
              required: [
                "prediction",
                "confidence",
                "attackCategory",
                "severity",
                "reason",
              ],
              properties: {
                prediction: { type: Type.STRING },
                confidence: { type: Type.NUMBER },
                attackCategory: { type: Type.STRING },
                severity: { type: Type.STRING },
                reason: { type: Type.STRING },
              },
            },
          },
        });

        const parsed = JSON.parse(stripJsonFences(response.text ?? "{}"));
        const isAttack = parsed?.prediction === "Attack";

        res.json({
          prediction: isAttack ? "Attack" : "Normal",
          confidence:
            typeof parsed?.confidence === "number" ? parsed.confidence : 0,
          attackCategory:
            typeof parsed?.attackCategory === "string" &&
            parsed.attackCategory.trim()
              ? parsed.attackCategory.trim()
              : isAttack
              ? "Intrusion"
              : "Normal",
          severity: normalizeSeverity(parsed?.severity, isAttack),
          reason: typeof parsed?.reason === "string" ? parsed.reason : "",
          protocol: extracted.protocol,
          source_ip: extracted.source_ip,
          dest_ip: extracted.dest_ip,
        });
      } catch (err) {
        handleGeminiError(res, err);
      }
    }
  );

  app.post(
    "/api/gemini/predict-batch",
    requireAuth,
    async (req: AuthRequest, res) => {
      const { lines } = req.body ?? {};
      if (!Array.isArray(lines) || lines.length === 0 || lines.length > 10) {
        res
          .status(400)
          .json({ error: "lines must be an array of 1 to 10 traffic entries." });
        return;
      }

      const cleanedLines = lines
        .map((l) => String(l ?? "").trim())
        .filter(Boolean);
      if (cleanedLines.length === 0) {
        res.status(400).json({ error: "No non-empty traffic lines provided." });
        return;
      }

      try {
        const userSettings = await getOrCreateUserSettings(req.user!.uid);
        const ai = getGeminiClient();
        const response = await generateWithFallback(ai, {
          contents: `Analyze each of these ${cleanedLines.length} network packet/log lines for an IDS.
Lines:
${cleanedLines.map((line, i) => `${i + 1}. ${line}`).join("\n")}

Return a JSON array of exactly ${cleanedLines.length} objects in the same order, each with:
- index (1-based integer)
- prediction ('Attack' or 'Normal')
- confidence (0-1)
- attackCategory (e.g. 'Normal', 'DoS', 'Exploits', 'Generic', 'Reconnaissance', 'Fuzzers')
- severity ('Critical', 'High', 'Medium', or 'Low')
- reason (brief explanation)`,
          config: {
            responseMimeType: "application/json",
            responseSchema: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                required: [
                  "index",
                  "prediction",
                  "confidence",
                  "attackCategory",
                  "severity",
                  "reason",
                ],
                properties: {
                  index: { type: Type.INTEGER },
                  prediction: { type: Type.STRING },
                  confidence: { type: Type.NUMBER },
                  attackCategory: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  reason: { type: Type.STRING },
                },
              },
            },
          },
        });

        const parsed = JSON.parse(stripJsonFences(response.text ?? "[]"));
        const results = cleanedLines.map((line, idx) => {
          const item = Array.isArray(parsed)
            ? parsed.find((x) => x?.index === idx + 1) ?? parsed[idx]
            : undefined;
          const isAttack = item?.prediction === "Attack";
          const extracted = extractTrafficMetadata(
            line,
            userSettings.defaultProtocol
          );
          return {
            line,
            prediction: (isAttack ? "Attack" : "Normal") as "Attack" | "Normal",
            confidence:
              typeof item?.confidence === "number" ? item.confidence : 0,
            attackCategory:
              typeof item?.attackCategory === "string" &&
              item.attackCategory.trim()
                ? item.attackCategory.trim()
                : isAttack
                ? "Intrusion"
                : "Normal",
            severity: normalizeSeverity(item?.severity, isAttack),
            reason: typeof item?.reason === "string" ? item.reason : "",
            protocol: extracted.protocol,
            source_ip: extracted.source_ip,
            dest_ip: extracted.dest_ip,
          };
        });

        res.json({ results });
      } catch (err) {
        handleGeminiError(res, err);
      }
    }
  );

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: false,
        allowedHosts: true,
      },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), "dist");
    app.use(express.static(distPath));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distPath, "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

startServer();
