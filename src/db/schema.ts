import { relations } from "drizzle-orm";
import {
  boolean,
  doublePrecision,
  integer,
  pgTable,
  serial,
  text,
  timestamp,
} from "drizzle-orm/pg-core";

export const users = pgTable("users", {
  id: serial("id").primaryKey(),
  uid: text("uid").notNull().unique(),
  username: text("username").unique(),
  passwordHash: text("password_hash"),
  email: text("email").notNull(),
  displayName: text("display_name"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const datasets = pgTable("datasets", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull(),
  name: text("name").notNull(),
  rowCount: integer("row_count").notNull(),
  colCount: integer("col_count").notNull(),
  classDistributionJson: text("class_distribution_json").notNull(),
  featureImportanceJson: text("feature_importance_json").notNull(),
  summary: text("summary"),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const reports = pgTable("reports", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull(),
  timestamp: timestamp("timestamp").defaultNow().notNull(),
  accuracy: doublePrecision("accuracy").notNull(),
  precision: doublePrecision("precision").notNull(),
  recall: doublePrecision("recall").notNull(),
  f1Score: doublePrecision("f1_score").notNull(),
  attackCount: integer("attack_count").notNull(),
  normalCount: integer("normal_count").notNull(),
  ganSamplesGenerated: integer("gan_samples_generated").default(0).notNull(),
  trainingTime: doublePrecision("training_time").default(0).notNull(),
  datasetName: text("dataset_name").notNull(),
});

export const predictions = pgTable("predictions", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull(),
  timestamp: timestamp("timestamp").defaultNow().notNull(),
  sourceIp: text("source_ip").notNull(),
  destIp: text("dest_ip").notNull(),
  protocol: text("protocol").notNull(),
  prediction: text("prediction").notNull(),
  confidence: doublePrecision("confidence").notNull(),
  attackCategory: text("attack_category").default("Normal").notNull(),
  severity: text("severity").default("Low").notNull(),
  reason: text("reason").default("").notNull(),
});

export const alerts = pgTable("alerts", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull(),
  predictionId: integer("prediction_id").references(() => predictions.id, {
    onDelete: "set null",
  }),
  title: text("title").notNull(),
  sourceIp: text("source_ip").notNull(),
  protocol: text("protocol").notNull(),
  attackCategory: text("attack_category").default("Intrusion").notNull(),
  severity: text("severity").default("High").notNull(),
  status: text("status").default("Open").notNull(),
  notes: text("notes").default("").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
  updatedAt: timestamp("updated_at").defaultNow().notNull(),
});

export const blockedIps = pgTable("blocked_ips", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull(),
  ipAddress: text("ip_address").notNull(),
  reason: text("reason").notNull(),
  severity: text("severity").default("High").notNull(),
  status: text("status").default("active").notNull(),
  createdAt: timestamp("created_at").defaultNow().notNull(),
});

export const settings = pgTable("settings", {
  id: serial("id").primaryKey(),
  userUid: text("user_uid")
    .references(() => users.uid, { onDelete: "cascade" })
    .notNull()
    .unique(),
  confidenceThreshold: doublePrecision("confidence_threshold")
    .default(0.75)
    .notNull(),
  autoSavePredictions: boolean("auto_save_predictions")
    .default(true)
    .notNull(),
  autoCreateAlerts: boolean("auto_create_alerts").default(true).notNull(),
  defaultProtocol: text("default_protocol").default("TCP").notNull(),
});

export const usersRelations = relations(users, ({ many, one }) => ({
  datasets: many(datasets),
  reports: many(reports),
  predictions: many(predictions),
  alerts: many(alerts),
  blockedIps: many(blockedIps),
  settings: one(settings),
}));
