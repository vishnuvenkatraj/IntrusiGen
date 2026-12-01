import crypto from "crypto";
import { and, desc, eq, sql } from "drizzle-orm";
import { db } from "./index.ts";
import {
  alerts,
  blockedIps,
  datasets,
  predictions,
  reports,
  settings,
  users,
} from "./schema.ts";

export async function findUserByUsername(username: string) {
  try {
    const normalized = username.trim().toLowerCase();
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.username, normalized))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error("Failed to look up user by username:", error);
    throw new Error("Database query failed while looking up user.", {
      cause: error,
    });
  }
}

export async function findUserByUid(uid: string) {
  try {
    const rows = await db
      .select()
      .from(users)
      .where(eq(users.uid, uid))
      .limit(1);
    return rows[0] ?? null;
  } catch (error) {
    console.error("Failed to look up user by uid:", error);
    throw new Error("Database query failed while verifying session.", {
      cause: error,
    });
  }
}

export async function createPasswordUser(
  username: string,
  passwordHash: string
) {
  try {
    const normalized = username.trim().toLowerCase();
    const uid = `user_${crypto.randomUUID()}`;
    const result = await db
      .insert(users)
      .values({
        uid,
        username: normalized,
        passwordHash,
        email: `${normalized}@intrusigen.local`,
        displayName: username.trim(),
      })
      .returning();
    return result[0];
  } catch (error) {
    console.error("Failed to create password user:", error);
    throw new Error("Failed to create user account.", { cause: error });
  }
}

export async function getOrCreateUser(
  uid: string,
  email: string,
  displayName?: string | null
) {
  try {
    const result = await db
      .insert(users)
      .values({
        uid,
        email,
        displayName: displayName ?? null,
      })
      .onConflictDoUpdate({
        target: users.uid,
        set: {
          email,
          ...(displayName !== undefined ? { displayName } : {}),
        },
      })
      .returning();

    return result[0];
  } catch (error) {
    console.error("Failed to upsert user:", error);
    throw new Error("Failed to synchronize user profile.", { cause: error });
  }
}

export async function getUserOverviewStats(userUid: string) {
  try {
    const [reportAgg] = await db
      .select({
        count: sql<number>`count(*)::int`,
        avgAccuracy: sql<number | null>`avg(${reports.accuracy})`,
      })
      .from(reports)
      .where(eq(reports.userUid, userUid));

    const [predAgg] = await db
      .select({
        total: sql<number>`count(*)::int`,
        attacks: sql<number>`coalesce(sum(case when ${predictions.prediction} = 'Attack' then 1 else 0 end), 0)::int`,
        normals: sql<number>`coalesce(sum(case when ${predictions.prediction} = 'Normal' then 1 else 0 end), 0)::int`,
      })
      .from(predictions)
      .where(eq(predictions.userUid, userUid));

    const [alertAgg] = await db
      .select({
        openAlerts: sql<number>`coalesce(sum(case when ${alerts.status} in ('Open', 'Investigating') then 1 else 0 end), 0)::int`,
      })
      .from(alerts)
      .where(eq(alerts.userUid, userUid));

    const [blockAgg] = await db
      .select({
        activeBlocks: sql<number>`coalesce(sum(case when ${blockedIps.status} = 'active' then 1 else 0 end), 0)::int`,
      })
      .from(blockedIps)
      .where(eq(blockedIps.userUid, userUid));

    const [datasetAgg] = await db
      .select({
        savedDatasets: sql<number>`count(*)::int`,
      })
      .from(datasets)
      .where(eq(datasets.userUid, userUid));

    return {
      totalReports: reportAgg?.count ?? 0,
      totalPredictions: predAgg?.total ?? 0,
      attackCount: predAgg?.attacks ?? 0,
      normalCount: predAgg?.normals ?? 0,
      avgAccuracy: reportAgg?.avgAccuracy ?? null,
      openAlerts: alertAgg?.openAlerts ?? 0,
      activeBlocks: blockAgg?.activeBlocks ?? 0,
      savedDatasets: datasetAgg?.savedDatasets ?? 0,
    };
  } catch (error) {
    console.error("Failed to fetch overview stats:", error);
    throw new Error("Database query failed while loading dashboard metrics.", {
      cause: error,
    });
  }
}

export async function getOrCreateUserSettings(userUid: string) {
  try {
    const existing = await db
      .select()
      .from(settings)
      .where(eq(settings.userUid, userUid))
      .limit(1);

    if (existing.length > 0) {
      return existing[0];
    }

    const inserted = await db
      .insert(settings)
      .values({
        userUid,
        confidenceThreshold: 0.75,
        autoSavePredictions: true,
        autoCreateAlerts: true,
        defaultProtocol: "TCP",
      })
      .onConflictDoNothing({ target: settings.userUid })
      .returning();

    if (inserted.length > 0) {
      return inserted[0];
    }

    const fallback = await db
      .select()
      .from(settings)
      .where(eq(settings.userUid, userUid))
      .limit(1);
    return fallback[0];
  } catch (error) {
    console.error("Failed to get or create settings:", error);
    throw new Error("Database query failed while loading settings.", {
      cause: error,
    });
  }
}

export async function updateUserSettings(
  userUid: string,
  payload: {
    confidenceThreshold: number;
    autoSavePredictions: boolean;
    autoCreateAlerts: boolean;
    defaultProtocol: string;
  }
) {
  try {
    const [updated] = await db
      .insert(settings)
      .values({
        userUid,
        confidenceThreshold: payload.confidenceThreshold,
        autoSavePredictions: payload.autoSavePredictions,
        autoCreateAlerts: payload.autoCreateAlerts,
        defaultProtocol: payload.defaultProtocol,
      })
      .onConflictDoUpdate({
        target: settings.userUid,
        set: {
          confidenceThreshold: payload.confidenceThreshold,
          autoSavePredictions: payload.autoSavePredictions,
          autoCreateAlerts: payload.autoCreateAlerts,
          defaultProtocol: payload.defaultProtocol,
        },
      })
      .returning();

    return updated;
  } catch (error) {
    console.error("Failed to update settings:", error);
    throw new Error("Database query failed while saving settings.", {
      cause: error,
    });
  }
}

export async function listDatasets(userUid: string) {
  try {
    return await db
      .select()
      .from(datasets)
      .where(eq(datasets.userUid, userUid))
      .orderBy(desc(datasets.createdAt))
      .limit(20);
  } catch (error) {
    console.error("Failed to list datasets:", error);
    throw new Error("Database query failed while loading saved datasets.", {
      cause: error,
    });
  }
}

export async function createDatasetRecord(
  userUid: string,
  payload: {
    name: string;
    rowCount: number;
    colCount: number;
    classDistributionJson: string;
    featureImportanceJson: string;
    summary?: string | null;
  }
) {
  try {
    const [inserted] = await db
      .insert(datasets)
      .values({
        userUid,
        name: payload.name,
        rowCount: payload.rowCount,
        colCount: payload.colCount,
        classDistributionJson: payload.classDistributionJson,
        featureImportanceJson: payload.featureImportanceJson,
        summary: payload.summary ?? null,
      })
      .returning();
    return inserted;
  } catch (error) {
    console.error("Failed to save dataset record:", error);
    throw new Error("Database query failed while saving dataset profile.", {
      cause: error,
    });
  }
}

export async function deleteDatasetRecord(userUid: string, id: number) {
  try {
    const deleted = await db
      .delete(datasets)
      .where(and(eq(datasets.id, id), eq(datasets.userUid, userUid)))
      .returning();
    return deleted.length;
  } catch (error) {
    console.error("Failed to delete dataset record:", error);
    throw new Error("Database query failed while deleting dataset profile.", {
      cause: error,
    });
  }
}

export async function listReports(userUid: string) {
  try {
    return await db
      .select()
      .from(reports)
      .where(eq(reports.userUid, userUid))
      .orderBy(desc(reports.timestamp));
  } catch (error) {
    console.error("Failed to list reports:", error);
    throw new Error("Database query failed while loading training reports.", {
      cause: error,
    });
  }
}

export async function createReport(
  userUid: string,
  payload: {
    accuracy: number;
    precision: number;
    recall: number;
    f1Score: number;
    attackCount: number;
    normalCount: number;
    ganSamplesGenerated: number;
    trainingTime: number;
    datasetName: string;
  }
) {
  try {
    const [inserted] = await db
      .insert(reports)
      .values({
        userUid,
        accuracy: payload.accuracy,
        precision: payload.precision,
        recall: payload.recall,
        f1Score: payload.f1Score,
        attackCount: payload.attackCount,
        normalCount: payload.normalCount,
        ganSamplesGenerated: payload.ganSamplesGenerated,
        trainingTime: payload.trainingTime,
        datasetName: payload.datasetName,
      })
      .returning();
    return inserted;
  } catch (error) {
    console.error("Failed to save report:", error);
    throw new Error("Database query failed while saving training report.", {
      cause: error,
    });
  }
}

export async function clearReports(userUid: string) {
  try {
    const deleted = await db
      .delete(reports)
      .where(eq(reports.userUid, userUid))
      .returning();
    return deleted.length;
  } catch (error) {
    console.error("Failed to clear reports:", error);
    throw new Error("Database query failed while clearing training reports.", {
      cause: error,
    });
  }
}

export async function listPredictions(userUid: string) {
  try {
    return await db
      .select()
      .from(predictions)
      .where(eq(predictions.userUid, userUid))
      .orderBy(desc(predictions.timestamp))
      .limit(100);
  } catch (error) {
    console.error("Failed to list predictions:", error);
    throw new Error("Database query failed while loading prediction logs.", {
      cause: error,
    });
  }
}

export async function createPrediction(
  userUid: string,
  payload: {
    sourceIp: string;
    destIp: string;
    protocol: string;
    prediction: "Attack" | "Normal";
    confidence: number;
    attackCategory: string;
    severity: string;
    reason: string;
  }
) {
  try {
    const [inserted] = await db
      .insert(predictions)
      .values({
        userUid,
        sourceIp: payload.sourceIp,
        destIp: payload.destIp,
        protocol: payload.protocol,
        prediction: payload.prediction,
        confidence: payload.confidence,
        attackCategory: payload.attackCategory,
        severity: payload.severity,
        reason: payload.reason,
      })
      .returning();
    return inserted;
  } catch (error) {
    console.error("Failed to create prediction:", error);
    throw new Error("Database query failed while saving prediction log.", {
      cause: error,
    });
  }
}

export async function clearPredictions(userUid: string) {
  try {
    const deleted = await db
      .delete(predictions)
      .where(eq(predictions.userUid, userUid))
      .returning();
    return deleted.length;
  } catch (error) {
    console.error("Failed to clear predictions:", error);
    throw new Error("Database query failed while clearing prediction logs.", {
      cause: error,
    });
  }
}

export async function listAlerts(userUid: string) {
  try {
    return await db
      .select()
      .from(alerts)
      .where(eq(alerts.userUid, userUid))
      .orderBy(desc(alerts.createdAt))
      .limit(100);
  } catch (error) {
    console.error("Failed to list alerts:", error);
    throw new Error("Database query failed while loading incident alerts.", {
      cause: error,
    });
  }
}

export async function createAlert(
  userUid: string,
  payload: {
    predictionId?: number | null;
    title: string;
    sourceIp: string;
    protocol: string;
    attackCategory: string;
    severity: string;
    notes?: string;
  }
) {
  try {
    const [inserted] = await db
      .insert(alerts)
      .values({
        userUid,
        predictionId: payload.predictionId ?? null,
        title: payload.title,
        sourceIp: payload.sourceIp,
        protocol: payload.protocol,
        attackCategory: payload.attackCategory,
        severity: payload.severity,
        status: "Open",
        notes: payload.notes ?? "",
      })
      .returning();
    return inserted;
  } catch (error) {
    console.error("Failed to create alert:", error);
    throw new Error("Database query failed while creating incident alert.", {
      cause: error,
    });
  }
}

export async function updateAlert(
  userUid: string,
  id: number,
  payload: { status?: string; notes?: string; severity?: string }
) {
  try {
    const [updated] = await db
      .update(alerts)
      .set({
        ...(payload.status !== undefined ? { status: payload.status } : {}),
        ...(payload.notes !== undefined ? { notes: payload.notes } : {}),
        ...(payload.severity !== undefined ? { severity: payload.severity } : {}),
        updatedAt: new Date(),
      })
      .where(and(eq(alerts.id, id), eq(alerts.userUid, userUid)))
      .returning();
    return updated ?? null;
  } catch (error) {
    console.error("Failed to update alert:", error);
    throw new Error("Database query failed while updating incident alert.", {
      cause: error,
    });
  }
}

export async function deleteAlert(userUid: string, id: number) {
  try {
    const deleted = await db
      .delete(alerts)
      .where(and(eq(alerts.id, id), eq(alerts.userUid, userUid)))
      .returning();
    return deleted.length;
  } catch (error) {
    console.error("Failed to delete alert:", error);
    throw new Error("Database query failed while deleting incident alert.", {
      cause: error,
    });
  }
}

export async function listBlockedIps(userUid: string) {
  try {
    return await db
      .select()
      .from(blockedIps)
      .where(eq(blockedIps.userUid, userUid))
      .orderBy(desc(blockedIps.createdAt));
  } catch (error) {
    console.error("Failed to list blocked IPs:", error);
    throw new Error("Database query failed while loading firewall blocklist.", {
      cause: error,
    });
  }
}

export async function createBlockedIp(
  userUid: string,
  payload: { ipAddress: string; reason: string; severity: string }
) {
  try {
    const existing = await db
      .select()
      .from(blockedIps)
      .where(
        and(
          eq(blockedIps.userUid, userUid),
          eq(blockedIps.ipAddress, payload.ipAddress)
        )
      )
      .limit(1);

    if (existing.length > 0) {
      const [updated] = await db
        .update(blockedIps)
        .set({
          reason: payload.reason,
          severity: payload.severity,
          status: "active",
        })
        .where(eq(blockedIps.id, existing[0].id))
        .returning();
      return updated;
    }

    const [inserted] = await db
      .insert(blockedIps)
      .values({
        userUid,
        ipAddress: payload.ipAddress,
        reason: payload.reason,
        severity: payload.severity,
        status: "active",
      })
      .returning();
    return inserted;
  } catch (error) {
    console.error("Failed to create blocked IP rule:", error);
    throw new Error("Database query failed while creating firewall rule.", {
      cause: error,
    });
  }
}

export async function updateBlockedIpStatus(
  userUid: string,
  id: number,
  status: "active" | "released"
) {
  try {
    const [updated] = await db
      .update(blockedIps)
      .set({ status })
      .where(and(eq(blockedIps.id, id), eq(blockedIps.userUid, userUid)))
      .returning();
    return updated ?? null;
  } catch (error) {
    console.error("Failed to update firewall rule:", error);
    throw new Error("Database query failed while updating firewall rule.", {
      cause: error,
    });
  }
}

export async function deleteBlockedIp(userUid: string, id: number) {
  try {
    const deleted = await db
      .delete(blockedIps)
      .where(and(eq(blockedIps.id, id), eq(blockedIps.userUid, userUid)))
      .returning();
    return deleted.length;
  } catch (error) {
    console.error("Failed to delete firewall rule:", error);
    throw new Error("Database query failed while deleting firewall rule.", {
      cause: error,
    });
  }
}
