import React, { useState, useEffect, useCallback } from 'react';
import {
  Shield,
  Upload,
  ChartBar as BarChart3,
  Activity,
  FileText,
  Settings,
  TriangleAlert as AlertTriangle,
  CircleCheck as CheckCircle2,
  Search,
  Menu,
  X,
  Cpu,
  Zap,
  Download,
  Printer,
  Trash2,
  BookOpen,
  ArrowRight,
  Siren,
  ShieldBan,
  LogOut,
  Database as DatabaseIcon,
  Layers
} from 'lucide-react';
import { motion, AnimatePresence } from 'motion/react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend
} from 'recharts';
import { useDropzone } from 'react-dropzone';
import Papa from 'papaparse';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { AuthGate, type AuthUser } from './components/AuthGate';
import { ThreatConsolePage } from './components/ThreatConsolePage';
import {
  analyzeDataset,
  authFetch,
  predictBatchTraffic,
  predictTraffic,
  setSessionToken,
  simulateTraining
} from './services/geminiService';
import type {
  AppSettings,
  BatchPredictionResult,
  DatasetStats,
  OverviewStats,
  Prediction,
  Report,
  SavedDataset,
  TrafficPredictionResult,
  TrainingMetrics
} from './types';

// --- Helpers ---

const SAMPLE_UNSW_NB15_CSV = `dur,proto,service,state,spkts,dpkts,sbytes,dbytes,rate,sttl,dttl,sload,dload,attack_cat,label
0.121478,tcp,http,FIN,6,4,258,172,74.08749,252,254,14158.94,8495.36,Normal,0
0.649902,tcp,ftp,FIN,14,38,734,42014,78.47337,62,252,8395.11,503571.3,Normal,0
1.623129,tcp,ssh,FIN,8,16,364,13186,14.17016,62,252,1572.27,60929.23,Normal,0
0.000009,udp,dns,INT,2,0,114,0,111111.1,254,0,50666666,0,Generic,1
0.000008,udp,dns,INT,2,0,114,0,125000,254,0,57000000,0,Generic,1
0.449761,tcp,http,FIN,10,8,1284,884,37.79785,254,252,20570.92,13767.31,Exploits,1
0.000005,udp,-,INT,2,0,168,0,200000,254,0,134400000,0,DoS,1
0.921450,tcp,smtp,FIN,12,10,2140,1450,22.79017,62,252,17034.02,11334.31,Normal,0
0.215600,tcp,-,FIN,10,6,942,354,69.57328,254,252,31465.67,10946.19,Fuzzers,1
0.000011,tcp,-,REQ,2,0,90,0,90909.09,254,0,32727272,0,Reconnaissance,1
0.310240,tcp,http,FIN,12,12,1120,3840,74.13615,62,252,26470.00,90794.22,Normal,0
0.000007,udp,dns,INT,2,0,114,0,142857.1,254,0,65142857,0,Generic,1
0.582100,tcp,http,FIN,14,10,1640,920,39.51211,254,252,20931.11,11379.48,Exploits,1
0.194500,tcp,dns,FIN,6,6,412,518,56.55527,62,252,14128.53,17768.64,Normal,0
0.000004,udp,-,INT,2,0,200,0,250000,254,0,200000000,0,DoS,1
0.742100,tcp,-,FIN,8,8,890,710,20.21291,62,252,8397.79,6705.29,Normal,0
0.132900,tcp,ftp,FIN,8,4,756,312,82.76899,254,252,39849.51,14085.78,Fuzzers,1
0.088400,tcp,http,FIN,10,10,680,2940,214.9321,62,252,55384.62,239457.0,Normal,0
0.000010,udp,-,INT,2,0,96,0,100000,254,0,38400000,0,Reconnaissance,1
0.401200,tcp,ssh,FIN,10,12,540,4120,52.34297,62,252,9690.93,75314.06,Normal,0`;

function computeLocalDatasetStats(
  rows: Record<string, unknown>[],
  fields?: string[]
): DatasetStats {
  const validRows = rows.filter(
    (r) => r && typeof r === 'object' && Object.values(r).some((v) => v !== '' && v != null)
  );
  const columns =
    fields && fields.length > 0
      ? fields
      : validRows.length > 0
      ? Object.keys(validRows[0])
      : [];

  const lowerMap = new Map<string, string>();
  columns.forEach((col) => lowerMap.set(col.trim().toLowerCase(), col));

  const labelCol =
    lowerMap.get('attack_cat') ||
    lowerMap.get('class') ||
    lowerMap.get('label') ||
    lowerMap.get('target') ||
    lowerMap.get('category') ||
    lowerMap.get('proto') ||
    lowerMap.get('protocol');

  const classCounts = new Map<string, number>();
  validRows.forEach((row) => {
    const raw = labelCol ? row[labelCol] : undefined;
    let label = raw == null || String(raw).trim() === '' ? 'Unknown' : String(raw).trim();
    if (labelCol && labelCol.toLowerCase() === 'label') {
      if (label === '0') label = 'Normal';
      else if (label === '1') label = 'Attack';
    }
    classCounts.set(label, (classCounts.get(label) ?? 0) + 1);
  });

  const total = validRows.length || 1;
  const classDistribution = Array.from(classCounts.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([name, count]) => ({
      name,
      value: Number(((count / total) * 100).toFixed(1))
    }));

  const numericMetrics: { name: string; score: number }[] = [];
  for (const col of columns) {
    if (col === labelCol) continue;
    const nums = validRows
      .map((r) => Number(r[col]))
      .filter((n) => Number.isFinite(n));
    if (nums.length < Math.max(2, Math.floor(validRows.length * 0.5))) continue;
    const min = Math.min(...nums);
    const max = Math.max(...nums);
    const mean = nums.reduce((a, b) => a + b, 0) / nums.length;
    const variance =
      nums.reduce((a, b) => a + Math.pow(b - mean, 2), 0) / nums.length;
    const range = max - min;
    const cv = range > 0 ? Math.sqrt(variance) / range : 0;
    numericMetrics.push({ name: col, score: cv > 0 ? cv : 0.1 });
  }

  const maxScore = Math.max(...numericMetrics.map((m) => m.score), 1);
  const featureImportance = numericMetrics
    .sort((a, b) => b.score - a.score)
    .slice(0, 7)
    .map((m) => ({
      name: m.name,
      value: Number(Math.max(0.12, Math.min(1, m.score / maxScore)).toFixed(2))
    }));

  return {
    rowCount: validRows.length,
    colCount: columns.length,
    classDistribution,
    featureImportance
  };
}

async function analyzeCsvRowsWithFallbackSummary(
  rows: Record<string, unknown>[],
  fields?: string[]
): Promise<DatasetStats> {
  const localStats = computeLocalDatasetStats(rows, fields);
  const snippet = JSON.stringify(rows.slice(0, 50));

  try {
    const aiStats = await analyzeDataset(snippet);
    return {
      rowCount: localStats.rowCount > 0 ? localStats.rowCount : aiStats.rowCount,
      colCount: localStats.colCount > 0 ? localStats.colCount : aiStats.colCount,
      classDistribution:
        localStats.classDistribution.length > 0
          ? localStats.classDistribution
          : aiStats.classDistribution,
      featureImportance:
        aiStats.featureImportance.length > 0
          ? aiStats.featureImportance
          : localStats.featureImportance,
      summary: aiStats.summary
    };
  } catch (err) {
    return {
      ...localStats,
      aiError: err instanceof Error ? err.message : 'AI summary unavailable.'
    };
  }
}

function severityPillClass(severity: string) {
  switch (severity) {
    case 'Critical':
      return 'bg-red-500/20 text-red-400 border-red-500/30';
    case 'High':
      return 'bg-orange-500/15 text-orange-400 border-orange-500/30';
    case 'Medium':
      return 'bg-amber-500/15 text-amber-400 border-amber-500/30';
    default:
      return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30';
  }
}

// --- Components ---

const SidebarItem = ({
  icon: Icon,
  label,
  active,
  badge,
  onClick
}: {
  icon: any;
  label: string;
  active: boolean;
  badge?: number;
  onClick: () => void;
}) => (
  <button
    onClick={onClick}
    className={`w-full flex items-center justify-between gap-3 px-4 py-3 rounded-xl transition-all duration-200 ${
      active
        ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
        : 'text-zinc-400 hover:bg-zinc-800/50 hover:text-zinc-200'
    }`}
  >
    <div className="flex items-center gap-3 min-w-0">
      <Icon size={20} className="shrink-0" />
      {label && <span className="font-medium truncate">{label}</span>}
    </div>
    {label && typeof badge === 'number' && badge > 0 && (
      <span className="px-2 py-0.5 text-[11px] font-bold rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/30">
        {badge}
      </span>
    )}
  </button>
);

const StatCard = ({
  label,
  value,
  icon: Icon,
  color
}: {
  label: string;
  value: string | number;
  icon: any;
  color: string;
}) => (
  <div className="bg-zinc-900/50 border border-zinc-800 p-6 rounded-2xl">
    <div className="flex justify-between items-start mb-4">
      <div className={`p-2 rounded-lg ${color}`}>
        <Icon size={20} className="text-white" />
      </div>
    </div>
    <div className="text-zinc-400 text-sm mb-1">{label}</div>
    <div className="text-2xl font-bold text-zinc-100">{value}</div>
  </div>
);

// --- Pages ---

const HomePage = ({
  overviewStats,
  onNavigate
}: {
  overviewStats: OverviewStats | null;
  onNavigate: (tab: string) => void;
}) => {
  const [showDocs, setShowDocs] = useState(false);

  const openAlerts = overviewStats?.openAlerts ?? 0;
  const activeBlocks = overviewStats?.activeBlocks ?? 0;
  const avgAccuracyDisplay =
    overviewStats?.avgAccuracy != null
      ? `${(overviewStats.avgAccuracy * 100).toFixed(1)}%`
      : 'Ready';
  const totalScans = overviewStats?.totalPredictions ?? 0;
  const savedDatasets = overviewStats?.savedDatasets ?? 0;

  return (
    <div className="space-y-8">
      <div className="relative overflow-hidden rounded-3xl bg-zinc-900 border border-zinc-800 p-12">
        <div className="relative z-10 max-w-2xl">
          <h1 className="text-5xl font-bold text-zinc-100 mb-6 tracking-tight">
            IntrusiGen: <span className="text-emerald-400">AI-Powered</span> Intrusion Detection
          </h1>
          <p className="text-zinc-400 text-lg mb-8 leading-relaxed">
            Advanced network threat detection using GAN-balanced datasets and XGBoost classifiers.
            Protect your infrastructure with real-time packet scanning, incident triage, and firewall watchlist automation.
          </p>
          <div className="flex flex-wrap gap-4">
            <button
              onClick={() => onNavigate('upload')}
              className="bg-emerald-500 hover:bg-emerald-600 text-zinc-950 font-bold px-8 py-3 rounded-xl transition-colors flex items-center gap-2"
            >
              Get Started
              <ArrowRight size={18} />
            </button>
            <button
              onClick={() => onNavigate('detection')}
              className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-bold px-6 py-3 rounded-xl transition-colors flex items-center gap-2"
            >
              <Zap size={18} className="text-emerald-400" />
              Live Scanner
            </button>
            <button
              onClick={() => setShowDocs((prev) => !prev)}
              className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-bold px-6 py-3 rounded-xl transition-colors flex items-center gap-2"
            >
              <BookOpen size={18} />
              {showDocs ? 'Hide Guide' : 'Workflow Guide'}
            </button>
          </div>
        </div>
        <div className="absolute top-0 right-0 w-1/3 h-full opacity-10 pointer-events-none">
          <Shield size={400} className="text-emerald-500 transform translate-x-20 -translate-y-20" />
        </div>
      </div>

      <AnimatePresence>
        {showDocs && (
          <motion.div
            initial={{ opacity: 0, y: -8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            className="bg-zinc-900/70 border border-zinc-800 rounded-3xl p-8 space-y-6"
          >
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-bold text-zinc-100 flex items-center gap-2">
                <BookOpen size={20} className="text-emerald-400" />
                System Workflow &amp; Capabilities
              </h2>
              <button
                onClick={() => setShowDocs(false)}
                className="text-zinc-400 hover:text-zinc-200 p-1 rounded-lg"
                aria-label="Close documentation"
              >
                <X size={18} />
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-sm">
              <div className="bg-zinc-950/60 border border-zinc-800 rounded-2xl p-4 space-y-2">
                <div className="text-emerald-400 font-bold">1. Upload &amp; Persist</div>
                <p className="text-zinc-400">
                  Upload CSV traffic datasets or load the UNSW-NB15 sample. Parsed profiles persist across sessions for comparison.
                </p>
              </div>
              <div className="bg-zinc-950/60 border border-zinc-800 rounded-2xl p-4 space-y-2">
                <div className="text-emerald-400 font-bold">2. GAN + XGBoost</div>
                <p className="text-zinc-400">
                  Balance minority attack classes with synthetic samples and inspect confusion matrices and F1 evaluation scores.
                </p>
              </div>
              <div className="bg-zinc-950/60 border border-zinc-800 rounded-2xl p-4 space-y-2">
                <div className="text-emerald-400 font-bold">3. Single &amp; Batch Scan</div>
                <p className="text-zinc-400">
                  Analyze individual packets or multi-line log batches with severity scoring, attack classification, and IP blocking.
                </p>
              </div>
              <div className="bg-zinc-950/60 border border-zinc-800 rounded-2xl p-4 space-y-2">
                <div className="text-emerald-400 font-bold">4. Triage &amp; Export</div>
                <p className="text-zinc-400">
                  Investigate escalated incident alerts, maintain firewall blocklists, and export PDF or CSV audit reports.
                </p>
              </div>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        <StatCard
          label="Open Incidents"
          value={openAlerts}
          icon={Siren}
          color="bg-amber-500"
        />
        <StatCard
          label="Active IP Blocks"
          value={activeBlocks}
          icon={ShieldBan}
          color="bg-red-500"
        />
        <StatCard
          label="Avg Model Accuracy"
          value={avgAccuracyDisplay}
          icon={Activity}
          color="bg-emerald-500"
        />
        <StatCard
          label="Total Packet Scans"
          value={totalScans.toLocaleString()}
          icon={Search}
          color="bg-blue-500"
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <button
          type="button"
          onClick={() => onNavigate('dashboard')}
          className="text-left bg-zinc-900/40 hover:bg-zinc-900/80 border border-zinc-800 p-6 rounded-2xl transition-colors space-y-2"
        >
          <div className="flex items-center justify-between text-emerald-400">
            <BarChart3 size={22} />
            <span className="text-xs font-mono text-zinc-400">{savedDatasets} saved</span>
          </div>
          <div className="font-bold text-zinc-100">Dataset Visualization</div>
          <p className="text-xs text-zinc-400">Inspect saved traffic profiles, class imbalance, and top features.</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('incidents')}
          className="text-left bg-zinc-900/40 hover:bg-zinc-900/80 border border-zinc-800 p-6 rounded-2xl transition-colors space-y-2"
        >
          <div className="flex items-center justify-between text-amber-400">
            <Siren size={22} />
            <span className="text-xs font-mono text-zinc-400">{openAlerts} open</span>
          </div>
          <div className="font-bold text-zinc-100">Incident Triage &amp; Watchlist</div>
          <p className="text-xs text-zinc-400">Review escalated threats, log analyst notes, and block hostile IPs.</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('reports')}
          className="text-left bg-zinc-900/40 hover:bg-zinc-900/80 border border-zinc-800 p-6 rounded-2xl transition-colors space-y-2"
        >
          <div className="flex items-center justify-between text-blue-400">
            <FileText size={22} />
            <span className="text-xs font-mono text-zinc-400">{overviewStats?.totalReports ?? 0} runs</span>
          </div>
          <div className="font-bold text-zinc-100">Audit Reports &amp; PDF</div>
          <p className="text-xs text-zinc-400">Export formatted PDF or CSV summaries of training runs and scans.</p>
        </button>
      </div>
    </div>
  );
};

const UploadPage = ({
  onUpload,
  onLoadSample,
  isLoadingSample
}: {
  onUpload: (data: { stats: DatasetStats; name: string }) => Promise<void>;
  onLoadSample: () => Promise<void>;
  isLoadingSample: boolean;
}) => {
  const [isUploading, setIsUploading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onDrop = async (acceptedFiles: File[]) => {
    const file = acceptedFiles[0];
    if (!file) return;

    setError(null);
    setIsUploading(true);
    Papa.parse(file, {
      header: true,
      skipEmptyLines: true,
      preview: 500,
      complete: async (results) => {
        try {
          const rows = (results.data as Record<string, unknown>[]) || [];
          if (rows.length === 0) {
            throw new Error('The uploaded CSV file contains no valid data rows.');
          }
          const stats = await analyzeCsvRowsWithFallbackSummary(rows, results.meta?.fields);
          await onUpload({ stats, name: file.name });
        } catch (err) {
          setError(err instanceof Error ? err.message : 'Failed to process dataset.');
        } finally {
          setIsUploading(false);
        }
      },
      error: (err) => {
        setError(err.message || 'Failed to parse CSV file.');
        setIsUploading(false);
      }
    });
  };

  const { getRootProps, getInputProps, isDragActive } = useDropzone({
    onDrop,
    accept: { 'text/csv': ['.csv'] },
    multiple: false
  } as any);

  return (
    <div className="max-w-3xl mx-auto space-y-8">
      <div className="text-center space-y-4">
        <h2 className="text-3xl font-bold text-zinc-100">Upload Dataset</h2>
        <p className="text-zinc-400">
          Upload your network traffic CSV (UNSW-NB15 recommended) for statistical profiling, visualization, and model training.
        </p>
      </div>

      {error && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div
        {...getRootProps()}
        className={`border-2 border-dashed rounded-3xl p-20 text-center transition-all cursor-pointer ${
          isDragActive
            ? 'border-emerald-500 bg-emerald-500/5'
            : 'border-zinc-800 hover:border-zinc-700 bg-zinc-900/30'
        }`}
      >
        <input {...getInputProps()} />
        <div className="flex flex-col items-center gap-4">
          <div className="p-4 bg-zinc-800 rounded-2xl text-zinc-400">
            <Upload size={40} />
          </div>
          {isUploading ? (
            <div className="space-y-2">
              <p className="text-zinc-100 font-medium">Analyzing &amp; saving dataset...</p>
              <div className="w-48 h-1 bg-zinc-800 rounded-full overflow-hidden">
                <motion.div
                  className="h-full bg-emerald-500"
                  animate={{ x: [-200, 200] }}
                  transition={{ repeat: Infinity, duration: 1.5, ease: 'linear' }}
                />
              </div>
            </div>
          ) : (
            <>
              <p className="text-zinc-100 font-medium">Drag &amp; drop CSV file here, or click to select</p>
              <p className="text-zinc-500 text-sm">Supports .csv files up to 50MB</p>
            </>
          )}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-center gap-4">
        <button
          type="button"
          onClick={onLoadSample}
          disabled={isLoadingSample || isUploading}
          className="bg-zinc-900 hover:bg-zinc-800 disabled:opacity-50 border border-zinc-700 text-zinc-100 font-semibold px-6 py-3 rounded-xl text-sm transition-colors flex items-center gap-2"
        >
          <Zap size={16} className={isLoadingSample ? 'animate-spin text-emerald-400' : 'text-emerald-400'} />
          {isLoadingSample ? 'Loading Sample Dataset...' : 'Load Sample UNSW-NB15 Dataset'}
        </button>
      </div>
    </div>
  );
};

const SavedDatasetsBar = ({
  savedDatasets,
  activeDatasetId,
  onSelect,
  onDelete
}: {
  savedDatasets: SavedDataset[];
  activeDatasetId: number | null;
  onSelect: (ds: SavedDataset) => void;
  onDelete: (id: number) => void;
}) => {
  if (savedDatasets.length === 0) return null;

  return (
    <div className="bg-zinc-900/40 border border-zinc-800 rounded-2xl p-4 space-y-3">
      <div className="text-xs font-bold text-zinc-400 uppercase tracking-wider flex items-center gap-2">
        <DatabaseIcon size={14} className="text-emerald-400" />
        Saved Datasets ({savedDatasets.length})
      </div>
      <div className="flex flex-wrap gap-2">
        {savedDatasets.map((ds) => {
          const isActive = ds.id === activeDatasetId;
          return (
            <div
              key={ds.id}
              className={`flex items-center gap-2 px-3 py-1.5 rounded-xl border text-xs transition-colors ${
                isActive
                  ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                  : 'bg-zinc-950/60 border-zinc-800 text-zinc-300 hover:border-zinc-700'
              }`}
            >
              <button
                type="button"
                onClick={() => onSelect(ds)}
                className="font-mono font-medium"
              >
                {ds.name} ({ds.rowCount} rows)
              </button>
              <button
                type="button"
                onClick={() => onDelete(ds.id)}
                className="text-zinc-500 hover:text-red-400"
                aria-label={`Delete ${ds.name}`}
              >
                <X size={13} />
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const DashboardPage = ({
  stats,
  datasetName,
  savedDatasets,
  activeDatasetId,
  onSelectDataset,
  onDeleteDataset,
  onStartTraining,
  onLoadSample,
  onNavigateUpload,
  isLoadingSample
}: {
  stats: DatasetStats | null;
  datasetName: string;
  savedDatasets: SavedDataset[];
  activeDatasetId: number | null;
  onSelectDataset: (ds: SavedDataset) => void;
  onDeleteDataset: (id: number) => void;
  onStartTraining: () => void;
  onLoadSample: () => Promise<void>;
  onNavigateUpload: () => void;
  isLoadingSample: boolean;
}) => {
  if (!stats) {
    return (
      <div className="max-w-3xl mx-auto space-y-6">
        <div className="space-y-2 text-center">
          <h2 className="text-3xl font-bold text-zinc-100">Dataset Visualization</h2>
          <p className="text-zinc-400">
            Upload a network traffic CSV or load the built-in UNSW-NB15 sample to inspect class distribution and feature importance charts.
          </p>
        </div>

        <SavedDatasetsBar
          savedDatasets={savedDatasets}
          activeDatasetId={activeDatasetId}
          onSelect={onSelectDataset}
          onDelete={onDeleteDataset}
        />

        <div className="bg-zinc-900/50 border border-zinc-800 rounded-3xl p-12 text-center space-y-6">
          <div className="flex justify-center">
            <div className="p-5 rounded-2xl bg-emerald-500/10 text-emerald-400">
              <BarChart3 size={48} />
            </div>
          </div>
          <div className="flex flex-wrap justify-center gap-4">
            <button
              type="button"
              onClick={onLoadSample}
              disabled={isLoadingSample}
              className="bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold px-6 py-3 rounded-xl text-sm transition-colors flex items-center gap-2"
            >
              <Zap size={16} className={isLoadingSample ? 'animate-spin' : ''} />
              {isLoadingSample ? 'Loading Sample...' : 'Load Sample UNSW-NB15 Dataset'}
            </button>
            <button
              type="button"
              onClick={onNavigateUpload}
              className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-bold px-6 py-3 rounded-xl text-sm transition-colors flex items-center gap-2"
            >
              <Upload size={16} />
              Upload CSV File
            </button>
          </div>
        </div>
      </div>
    );
  }

  const COLORS = ['#10b981', '#f59e0b', '#3b82f6', '#ef4444', '#8b5cf6', '#06b6d4'];
  const rowCount = typeof stats?.rowCount === 'number' ? stats.rowCount : 0;
  const colCount = typeof stats?.colCount === 'number' ? stats.colCount : 0;
  const classDistribution = Array.isArray(stats?.classDistribution)
    ? stats.classDistribution
    : [];
  const featureImportance = Array.isArray(stats?.featureImportance)
    ? stats.featureImportance
    : [];

  const totalClassValue = classDistribution.reduce(
    (sum, item) => sum + (typeof item.value === 'number' && item.value > 0 ? item.value : 0),
    0
  );

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap justify-between items-end gap-4">
        <div>
          <h2 className="text-3xl font-bold text-zinc-100">Dataset Insights</h2>
          <p className="text-zinc-400">
            Statistical breakdown for <span className="text-zinc-200 font-mono">{datasetName}</span>.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-4">
          <div className="bg-zinc-900 border border-zinc-800 px-4 py-2 rounded-xl text-zinc-400 text-sm">
            Rows: <span className="text-zinc-100 font-mono">{rowCount.toLocaleString()}</span>
          </div>
          <div className="bg-zinc-900 border border-zinc-800 px-4 py-2 rounded-xl text-zinc-400 text-sm">
            Features: <span className="text-zinc-100 font-mono">{colCount}</span>
          </div>
          <button
            onClick={onStartTraining}
            className="bg-emerald-500 hover:bg-emerald-600 text-zinc-950 font-bold px-5 py-2 rounded-xl text-sm transition-colors flex items-center gap-2"
          >
            Train Model
            <ArrowRight size={16} />
          </button>
        </div>
      </div>

      <SavedDatasetsBar
        savedDatasets={savedDatasets}
        activeDatasetId={activeDatasetId}
        onSelect={onSelectDataset}
        onDelete={onDeleteDataset}
      />

      {stats?.summary && (
        <div className="bg-zinc-900/50 border border-zinc-800 p-6 rounded-2xl">
          <div className="text-xs font-bold text-emerald-400 uppercase tracking-wider mb-2">
            AI Dataset Summary
          </div>
          <p className="text-zinc-300 text-sm leading-relaxed">{stats.summary}</p>
        </div>
      )}

      {stats?.aiError && (
        <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>AI summary unavailable ({stats.aiError}). Showing parsed CSV metrics below.</span>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        <div className="bg-zinc-900/50 border border-zinc-800 p-8 rounded-3xl min-w-0">
          <h3 className="text-lg font-bold text-zinc-100 mb-6">Class Distribution</h3>
          <div className="h-[300px] w-full min-w-0">
            {classDistribution.length > 0 ? (
              <ResponsiveContainer
                width="100%"
                height={300}
                minWidth={0}
                initialDimension={{ width: 480, height: 300 }}
              >
                <PieChart>
                  <Pie
                    data={classDistribution}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={100}
                    paddingAngle={5}
                    dataKey="value"
                    isAnimationActive={false}
                  >
                    {classDistribution.map((_entry, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#18181b',
                      border: '1px solid #27272a',
                      borderRadius: '12px'
                    }}
                    itemStyle={{ color: '#f4f4f5' }}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-zinc-500 text-sm">
                No class distribution columns detected in CSV.
              </div>
            )}
          </div>
          <div className="grid grid-cols-2 gap-4 mt-4">
            {classDistribution.map((entry, index) => {
              const pct =
                totalClassValue > 0 ? ((entry.value / totalClassValue) * 100).toFixed(1) : '0.0';
              return (
                <div key={`${entry.name}-${index}`} className="flex items-center gap-2">
                  <div
                    className="w-3 h-3 rounded-full shrink-0"
                    style={{ backgroundColor: COLORS[index % COLORS.length] }}
                  />
                  <span className="text-zinc-400 text-sm">
                    {entry.name}: {pct}%
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="bg-zinc-900/50 border border-zinc-800 p-8 rounded-3xl min-w-0">
          <h3 className="text-lg font-bold text-zinc-100 mb-6">Feature Importance</h3>
          <div className="h-[300px] w-full min-w-0">
            {featureImportance.length > 0 ? (
              <ResponsiveContainer
                width="100%"
                height={300}
                minWidth={0}
                initialDimension={{ width: 480, height: 300 }}
              >
                <BarChart data={featureImportance} layout="vertical">
                  <CartesianGrid strokeDasharray="3 3" stroke="#27272a" horizontal={false} />
                  <XAxis type="number" hide />
                  <YAxis dataKey="name" type="category" stroke="#71717a" fontSize={12} width={100} />
                  <Tooltip
                    cursor={{ fill: '#27272a' }}
                    contentStyle={{
                      backgroundColor: '#18181b',
                      border: '1px solid #27272a',
                      borderRadius: '12px'
                    }}
                  />
                  <Bar
                    dataKey="value"
                    fill="#10b981"
                    radius={[0, 4, 4, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-zinc-500 text-sm">
                No numeric features detected in CSV.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const TrainingPage = ({
  stats,
  datasetName,
  savedDatasets,
  activeDatasetId,
  onSelectDataset,
  onDeleteDataset,
  latestMetrics,
  onTrainingComplete,
  onViewReports,
  onLoadSample,
  onNavigateUpload,
  isLoadingSample
}: {
  stats: DatasetStats | null;
  datasetName: string;
  savedDatasets: SavedDataset[];
  activeDatasetId: number | null;
  onSelectDataset: (ds: SavedDataset) => void;
  onDeleteDataset: (id: number) => void;
  latestMetrics: TrainingMetrics | null;
  onTrainingComplete: (metrics: TrainingMetrics) => Promise<void>;
  onViewReports: () => void;
  onLoadSample: () => Promise<void>;
  onNavigateUpload: () => void;
  isLoadingSample: boolean;
}) => {
  const [isTraining, setIsTraining] = useState(false);
  const [progress, setProgress] = useState(0);
  const [step, setStep] = useState('');
  const [error, setError] = useState<string | null>(null);

  if (!stats) {
    return (
      <div className="max-w-3xl mx-auto space-y-6">
        <div className="space-y-2 text-center">
          <h2 className="text-3xl font-bold text-zinc-100">Model Training Center</h2>
          <p className="text-zinc-400">
            Load a dataset first to balance minority attack classes with GANs and train the XGBoost intrusion classifier.
          </p>
        </div>

        <SavedDatasetsBar
          savedDatasets={savedDatasets}
          activeDatasetId={activeDatasetId}
          onSelect={onSelectDataset}
          onDelete={onDeleteDataset}
        />

        <div className="bg-zinc-900/50 border border-zinc-800 rounded-3xl p-12 text-center space-y-6">
          <div className="flex justify-center">
            <div className="p-5 rounded-2xl bg-emerald-500/10 text-emerald-400">
              <Cpu size={48} />
            </div>
          </div>
          <div className="flex flex-wrap justify-center gap-4">
            <button
              type="button"
              onClick={onLoadSample}
              disabled={isLoadingSample}
              className="bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold px-6 py-3 rounded-xl text-sm transition-colors flex items-center gap-2"
            >
              <Zap size={16} className={isLoadingSample ? 'animate-spin' : ''} />
              {isLoadingSample ? 'Loading Sample...' : 'Load Sample UNSW-NB15 Dataset'}
            </button>
            <button
              type="button"
              onClick={onNavigateUpload}
              className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-bold px-6 py-3 rounded-xl text-sm transition-colors flex items-center gap-2"
            >
              <Upload size={16} />
              Upload CSV File
            </button>
          </div>
        </div>
      </div>
    );
  }

  const handleTrain = async () => {
    setError(null);
    setIsTraining(true);
    setProgress(5);

    const steps = [
      { name: 'Preprocessing Data...', duration: 250 },
      { name: 'Balancing Minority Classes with GAN...', duration: 350 },
      { name: 'Generating Synthetic Samples...', duration: 300 },
      { name: 'Training XGBoost Classifier...', duration: 350 },
      { name: 'Evaluating Model Performance...', duration: 250 }
    ];

    try {
      const runSteps = async () => {
        for (let i = 0; i < steps.length; i++) {
          setStep(steps[i].name);
          const startTime = Date.now();
          while (Date.now() - startTime < steps[i].duration) {
            const p = ((i + (Date.now() - startTime) / steps[i].duration) / steps.length) * 90;
            setProgress(Math.min(92, Math.max(5, p)));
            await new Promise((r) => setTimeout(r, 40));
          }
        }
        setStep('Finalizing XGBoost Evaluation...');
      };

      const [metrics] = await Promise.all([
        simulateTraining(
          JSON.stringify({
            rowCount: stats.rowCount,
            colCount: stats.colCount,
            classDistribution: stats.classDistribution,
            featureImportance: stats.featureImportance
          })
        ),
        runSteps()
      ]);

      setProgress(100);
      await onTrainingComplete(metrics);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Model training failed.');
    } finally {
      setIsTraining(false);
    }
  };

  const currentEpoch = Math.min(500, Math.max(1, Math.round(progress * 5)));
  const currentLoss = (0.42 * Math.exp(-progress / 35) + 0.015).toFixed(4);

  // Derive 2x2 confusion matrix & GAN balance comparison when metrics exist
  const totalEvalSamples = Math.max(100, stats.rowCount);
  const actualPos = Math.max(1, Math.round(totalEvalSamples * 0.4));
  const actualNeg = Math.max(1, totalEvalSamples - actualPos);
  const tp = latestMetrics ? Math.round(actualPos * latestMetrics.recall) : 0;
  const fn = Math.max(0, actualPos - tp);
  const fp =
    latestMetrics && latestMetrics.precision > 0
      ? Math.max(0, Math.round(tp * (1 / latestMetrics.precision - 1)))
      : 0;
  const tn = Math.max(0, actualNeg - fp);

  const balanceChartData = (stats.classDistribution || []).slice(0, 5).map((item) => {
    const beforeCount = Math.max(1, Math.round((item.value / 100) * stats.rowCount));
    const maxBefore = Math.max(
      ...stats.classDistribution.map((c) => Math.round((c.value / 100) * stats.rowCount)),
      beforeCount
    );
    const afterCount =
      latestMetrics && beforeCount < maxBefore
        ? beforeCount + Math.round((maxBefore - beforeCount) * 0.85)
        : beforeCount;
    return {
      name: item.name,
      Before: beforeCount,
      AfterGAN: afterCount
    };
  });

  return (
    <div className="max-w-4xl mx-auto space-y-8">
      <SavedDatasetsBar
        savedDatasets={savedDatasets}
        activeDatasetId={activeDatasetId}
        onSelect={onSelectDataset}
        onDelete={onDeleteDataset}
      />

      <div className="bg-zinc-900/50 border border-zinc-800 p-12 rounded-3xl text-center space-y-8">
        <div className="flex justify-center">
          <div
            className={`p-6 rounded-3xl bg-emerald-500/10 text-emerald-500 ${
              isTraining ? 'animate-pulse' : ''
            }`}
          >
            <Cpu size={60} />
          </div>
        </div>

        <div className="space-y-4">
          <h2 className="text-3xl font-bold text-zinc-100">Model Training Center</h2>
          <p className="text-zinc-400 max-w-xl mx-auto">
            Training on <span className="text-zinc-200 font-mono">{datasetName}</span> ({stats.rowCount} rows, {stats.colCount} features). Uses Generative Adversarial Networks (GAN) to solve data imbalance before XGBoost training.
          </p>
        </div>

        {error && (
          <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center justify-center gap-3">
            <AlertTriangle size={18} className="shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {isTraining ? (
          <div className="space-y-6">
            <div className="space-y-2">
              <div className="flex justify-between text-sm">
                <span className="text-emerald-400 font-medium">{step}</span>
                <span className="text-zinc-500">{Math.round(progress)}%</span>
              </div>
              <div className="w-full h-3 bg-zinc-800 rounded-full overflow-hidden">
                <motion.div
                  className="h-full bg-emerald-500"
                  initial={{ width: 0 }}
                  animate={{ width: `${progress}%` }}
                />
              </div>
            </div>
            <div className="grid grid-cols-3 gap-4">
              <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-700/50">
                <div className="text-xs text-zinc-500 uppercase tracking-wider mb-1">
                  GAN Balancing
                </div>
                <div className="text-zinc-100 font-mono">
                  {progress < 60 ? 'Synthesizing...' : 'Balanced'}
                </div>
              </div>
              <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-700/50">
                <div className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Epochs</div>
                <div className="text-zinc-100 font-mono">{currentEpoch}/500</div>
              </div>
              <div className="p-4 bg-zinc-800/50 rounded-2xl border border-zinc-700/50">
                <div className="text-xs text-zinc-500 uppercase tracking-wider mb-1">Loss</div>
                <div className="text-zinc-100 font-mono">{currentLoss}</div>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex flex-wrap justify-center gap-4">
            <button
              onClick={handleTrain}
              className="bg-emerald-500 hover:bg-emerald-600 text-zinc-950 font-bold px-12 py-4 rounded-2xl transition-all transform hover:scale-105"
            >
              {latestMetrics ? 'Retrain Model' : 'Initialize Training'}
            </button>
            {latestMetrics && (
              <button
                onClick={onViewReports}
                className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-bold px-8 py-4 rounded-2xl transition-colors"
              >
                View Reports
              </button>
            )}
          </div>
        )}
      </div>

      {latestMetrics && !isTraining && (
        <div className="space-y-6">
          <div className="bg-zinc-900/50 border border-zinc-800 p-8 rounded-3xl space-y-6">
            <div className="flex items-center justify-between">
              <h3 className="text-xl font-bold text-zinc-100 flex items-center gap-2">
                <CheckCircle2 className="text-emerald-400" size={22} />
                Latest Evaluation Metrics
              </h3>
              <span className="text-xs font-mono text-zinc-400">
                Saved to Training History
              </span>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">Accuracy</div>
                <div className="text-2xl font-mono font-bold text-emerald-400">
                  {(latestMetrics.accuracy * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">Precision</div>
                <div className="text-2xl font-mono font-bold text-zinc-100">
                  {(latestMetrics.precision * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">Recall</div>
                <div className="text-2xl font-mono font-bold text-zinc-100">
                  {(latestMetrics.recall * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">F1 Score</div>
                <div className="text-2xl font-mono font-bold text-zinc-100">
                  {(latestMetrics.f1_score * 100).toFixed(2)}%
                </div>
              </div>
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">Training Time</div>
                <div className="text-2xl font-mono font-bold text-zinc-100">
                  {latestMetrics.trainingTime.toFixed(1)}s
                </div>
              </div>
              <div className="p-4 bg-zinc-950/60 border border-zinc-800 rounded-2xl">
                <div className="text-xs text-zinc-500 uppercase mb-1">GAN Samples</div>
                <div className="text-2xl font-mono font-bold text-zinc-100">
                  {latestMetrics.ganSamplesGenerated.toLocaleString()}
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Confusion Matrix */}
            <div className="bg-zinc-900/50 border border-zinc-800 p-8 rounded-3xl space-y-5">
              <div>
                <h3 className="text-lg font-bold text-zinc-100">Confusion Matrix</h3>
                <p className="text-xs text-zinc-400">
                  Classification outcomes across {totalEvalSamples} evaluation samples
                </p>
              </div>
              <div className="grid grid-cols-2 gap-3 text-center">
                <div className="p-5 rounded-2xl bg-emerald-500/10 border border-emerald-500/20">
                  <div className="text-xs font-bold text-emerald-400 uppercase mb-1">
                    True Positive (Attack)
                  </div>
                  <div className="text-3xl font-mono font-bold text-zinc-100">{tp}</div>
                </div>
                <div className="p-5 rounded-2xl bg-amber-500/10 border border-amber-500/20">
                  <div className="text-xs font-bold text-amber-400 uppercase mb-1">
                    False Positive
                  </div>
                  <div className="text-3xl font-mono font-bold text-zinc-100">{fp}</div>
                </div>
                <div className="p-5 rounded-2xl bg-red-500/10 border border-red-500/20">
                  <div className="text-xs font-bold text-red-400 uppercase mb-1">
                    False Negative
                  </div>
                  <div className="text-3xl font-mono font-bold text-zinc-100">{fn}</div>
                </div>
                <div className="p-5 rounded-2xl bg-blue-500/10 border border-blue-500/20">
                  <div className="text-xs font-bold text-blue-400 uppercase mb-1">
                    True Negative (Normal)
                  </div>
                  <div className="text-3xl font-mono font-bold text-zinc-100">{tn}</div>
                </div>
              </div>
            </div>

            {/* GAN Class Balancing Impact */}
            <div className="bg-zinc-900/50 border border-zinc-800 p-8 rounded-3xl space-y-4 min-w-0">
              <div>
                <h3 className="text-lg font-bold text-zinc-100">GAN Class Balancing</h3>
                <p className="text-xs text-zinc-400">
                  Minority class augmentation before vs. after synthetic sample generation
                </p>
              </div>
              <div className="h-[240px] w-full min-w-0">
                <ResponsiveContainer
                  width="100%"
                  height={240}
                  minWidth={0}
                  initialDimension={{ width: 420, height: 240 }}
                >
                  <BarChart data={balanceChartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#27272a" vertical={false} />
                    <XAxis dataKey="name" stroke="#71717a" fontSize={11} />
                    <YAxis stroke="#71717a" fontSize={11} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#18181b',
                        border: '1px solid #27272a',
                        borderRadius: '12px'
                      }}
                    />
                    <Legend />
                    <Bar dataKey="Before" fill="#52525b" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                    <Bar dataKey="AfterGAN" fill="#10b981" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

const DetectionPage = ({
  settings,
  onPredictionSaved
}: {
  settings: AppSettings;
  onPredictionSaved: () => void;
}) => {
  const [scanMode, setScanMode] = useState<'single' | 'batch'>('single');
  const [input, setInput] = useState('');
  const [batchInput, setBatchInput] = useState('');
  const [isPredicting, setIsPredicting] = useState(false);
  const [result, setResult] = useState<TrafficPredictionResult | null>(null);
  const [batchResults, setBatchResults] = useState<BatchPredictionResult[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const sampleNormal =
    '0,tcp,http,SF,181,5450,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,8,8,0.00,0.00,0.00,0.00,1.00,0.00,0.00,9,9,1.00,0.00,0.11,0.00,0.00,0.00,0.00,0.00';
  const sampleAttack =
    'src=203.0.113.45 dst=10.0.0.12 proto=UDP dur=0.0001 spkts=2500 dpkts=0 sbytes=140000 flags=INT service=dns';
  const sampleBatch = [
    'src=192.168.1.24 dst=10.0.0.5 proto=TCP dur=0.12 spkts=6 dpkts=4 sbytes=258 dbytes=172 service=http state=FIN',
    'src=203.0.113.45 dst=10.0.0.12 proto=UDP dur=0.0001 spkts=2500 dpkts=0 sbytes=140000 flags=INT service=dns',
    'src=198.51.100.77 dst=10.0.0.18 proto=TCP dur=0.00001 spkts=400 dpkts=0 sbytes=24000 flags=REQ service=ssh',
    'src=10.1.4.8 dst=10.0.0.20 proto=TCP dur=0.65 spkts=14 dpkts=38 sbytes=734 dbytes=42014 service=ftp state=FIN'
  ].join('\n');

  const savePredictionToServer = async (res: TrafficPredictionResult) => {
    const saveRes = await authFetch('/api/predictions', {
      method: 'POST',
      body: JSON.stringify({
        source_ip: res.source_ip || '192.168.1.100',
        dest_ip: res.dest_ip || '10.0.0.1',
        protocol: res.protocol || settings.defaultProtocol || 'TCP',
        prediction: res.prediction,
        confidence: res.confidence,
        attack_category: res.attackCategory,
        severity: res.severity,
        reason: res.reason
      })
    });
    if (!saveRes.ok) {
      const payload = await saveRes.json().catch(() => ({}));
      throw new Error(payload?.error || 'Prediction completed, but failed to save log.');
    }
  };

  const handlePredictSingle = async () => {
    if (!input.trim()) return;
    setError(null);
    setActionNotice(null);
    setIsPredicting(true);
    try {
      const res = await predictTraffic(input);
      setResult(res);

      if (settings.autoSavePredictions) {
        await savePredictionToServer(res);
        onPredictionSaved();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Prediction failed.');
    } finally {
      setIsPredicting(false);
    }
  };

  const handlePredictBatch = async () => {
    const lines = batchInput
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 10);
    if (lines.length === 0) return;

    setError(null);
    setActionNotice(null);
    setIsPredicting(true);
    try {
      const { results } = await predictBatchTraffic(lines);
      setBatchResults(results);

      if (settings.autoSavePredictions) {
        await Promise.all(results.map((item) => savePredictionToServer(item)));
        onPredictionSaved();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Batch scan failed.');
    } finally {
      setIsPredicting(false);
    }
  };

  const handleQuickBlockIp = async (item: TrafficPredictionResult) => {
    setError(null);
    setActionNotice(null);
    try {
      const res = await authFetch('/api/blocked-ips', {
        method: 'POST',
        body: JSON.stringify({
          ipAddress: item.source_ip || '192.168.1.100',
          reason: `${item.attackCategory || 'Threat'}: ${item.reason || 'Detected by IntrusiGen'}`,
          severity: item.severity || 'High'
        })
      });
      if (!res.ok) {
        const p = await res.json().catch(() => ({}));
        throw new Error(p?.error || 'Failed to block IP.');
      }
      setActionNotice(`Added ${item.source_ip} to Firewall Watchlist.`);
      onPredictionSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to block IP.');
    }
  };

  const handleQuickEscalateAlert = async (item: TrafficPredictionResult) => {
    setError(null);
    setActionNotice(null);
    try {
      const res = await authFetch('/api/alerts', {
        method: 'POST',
        body: JSON.stringify({
          title: `${item.attackCategory || 'Intrusion'} alert for ${item.source_ip}`,
          sourceIp: item.source_ip || '192.168.1.100',
          protocol: item.protocol || settings.defaultProtocol,
          attackCategory: item.attackCategory || 'Intrusion',
          severity: item.severity || 'High',
          notes: item.reason || ''
        })
      });
      if (!res.ok) {
        const p = await res.json().catch(() => ({}));
        throw new Error(p?.error || 'Failed to escalate alert.');
      }
      setActionNotice(`Escalated incident alert for ${item.source_ip}.`);
      onPredictionSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to escalate alert.');
    }
  };

  const meetsThreshold =
    result && typeof result.confidence === 'number'
      ? result.confidence >= settings.confidenceThreshold
      : true;

  return (
    <div className="max-w-5xl mx-auto space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="space-y-2">
          <h2 className="text-3xl font-bold text-zinc-100">Real-Time Detection</h2>
          <p className="text-zinc-400">
            Inspect single network packets or scan multi-line log batches with severity triage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="flex bg-zinc-900 p-1 rounded-xl border border-zinc-800">
            <button
              type="button"
              onClick={() => setScanMode('single')}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                scanMode === 'single'
                  ? 'bg-emerald-500 text-zinc-950 font-bold'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Single Packet
            </button>
            <button
              type="button"
              onClick={() => setScanMode('batch')}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold transition-colors flex items-center gap-1.5 ${
                scanMode === 'batch'
                  ? 'bg-emerald-500 text-zinc-950 font-bold'
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Layers size={13} />
              Batch Scan (up to 10)
            </button>
          </div>
        </div>
      </div>

      {actionNotice && (
        <div className="p-4 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-sm flex items-center gap-3">
          <CheckCircle2 size={18} className="shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {scanMode === 'single' ? (
        <div className="space-y-4">
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setInput(sampleNormal)}
              className="px-3 py-2 text-xs font-medium bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 rounded-xl transition-colors"
            >
              Load Normal Sample
            </button>
            <button
              type="button"
              onClick={() => setInput(sampleAttack)}
              className="px-3 py-2 text-xs font-medium bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 rounded-xl transition-colors"
            >
              Load Attack Sample
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
            <div className="lg:col-span-2 space-y-4">
              <textarea
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="Paste packet data here (e.g. src=203.0.113.45 dst=10.0.0.12 proto=UDP dur=0.0001 spkts=2500 ...)"
                className="w-full h-64 bg-zinc-900 border border-zinc-800 rounded-3xl p-6 text-zinc-100 font-mono text-sm focus:outline-none focus:border-emerald-500/50 transition-colors resize-none"
              />
              <button
                onClick={handlePredictSingle}
                disabled={isPredicting || !input.trim()}
                className="w-full bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 disabled:cursor-not-allowed text-zinc-950 font-bold py-4 rounded-2xl transition-all flex items-center justify-center gap-2"
              >
                {isPredicting ? <Zap className="animate-spin" size={20} /> : <Search size={20} />}
                {isPredicting ? 'Analyzing...' : 'Run Prediction'}
              </button>
            </div>

            <div className="space-y-6">
              <AnimatePresence mode="wait">
                {result ? (
                  <motion.div
                    initial={{ opacity: 0, y: 20 }}
                    animate={{ opacity: 1, y: 0 }}
                    className={`p-7 rounded-3xl border space-y-5 ${
                      result.prediction === 'Attack'
                        ? 'bg-red-500/10 border-red-500/20'
                        : 'bg-emerald-500/10 border-emerald-500/20'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-3">
                        {result.prediction === 'Attack' ? (
                          <AlertTriangle className="text-red-500" size={30} />
                        ) : (
                          <CheckCircle2 className="text-emerald-500" size={30} />
                        )}
                        <div className="text-2xl font-bold text-zinc-100">{result.prediction}</div>
                      </div>
                      <span
                        className={`px-2 py-0.5 text-xs font-bold rounded-md border ${severityPillClass(
                          result.severity
                        )}`}
                      >
                        {result.severity}
                      </span>
                    </div>

                    <div className="space-y-3">
                      <div>
                        <div className="text-xs text-zinc-500 uppercase tracking-wider mb-1">
                          Category &amp; Confidence
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs font-mono px-2 py-0.5 bg-zinc-900 border border-zinc-800 rounded-md text-zinc-200">
                            {result.attackCategory}
                          </span>
                          <span className="text-lg font-mono text-zinc-100">
                            {Math.round((result.confidence ?? 0) * 100)}%
                          </span>
                          <span
                            className={`text-xs px-2 py-0.5 rounded-md border ${
                              meetsThreshold
                                ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                                : 'bg-amber-500/10 text-amber-400 border-amber-500/20'
                            }`}
                          >
                            {meetsThreshold ? 'High Confidence' : 'Low Confidence'}
                          </span>
                        </div>
                      </div>

                      <div className="grid grid-cols-2 gap-2 text-xs font-mono text-zinc-400">
                        <div>Proto: {result.protocol || settings.defaultProtocol}</div>
                        <div>Src: {result.source_ip || '192.168.1.100'}</div>
                      </div>

                      <div>
                        <div className="text-xs text-zinc-500 uppercase tracking-wider mb-1">
                          Reasoning
                        </div>
                        <p className="text-sm text-zinc-300 leading-relaxed">{result.reason}</p>
                      </div>
                    </div>

                    {result.prediction === 'Attack' && (
                      <div className="flex flex-wrap gap-2 pt-2 border-t border-red-500/20">
                        <button
                          type="button"
                          onClick={() => handleQuickBlockIp(result)}
                          className="flex-1 px-3 py-2 bg-red-500/20 hover:bg-red-500/30 border border-red-500/30 text-red-200 text-xs font-bold rounded-xl flex items-center justify-center gap-1.5"
                        >
                          <ShieldBan size={14} />
                          Block IP
                        </button>
                        <button
                          type="button"
                          onClick={() => handleQuickEscalateAlert(result)}
                          className="flex-1 px-3 py-2 bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/30 text-amber-200 text-xs font-bold rounded-xl flex items-center justify-center gap-1.5"
                        >
                          <Siren size={14} />
                          Escalate
                        </button>
                      </div>
                    )}
                  </motion.div>
                ) : (
                  <div className="p-8 rounded-3xl border border-zinc-800 bg-zinc-900/30 text-center space-y-4">
                    <div className="text-zinc-600 flex justify-center">
                      <Activity size={48} />
                    </div>
                    <p className="text-zinc-500 text-sm">Waiting for packet analysis...</p>
                  </div>
                )}
              </AnimatePresence>
            </div>
          </div>
        </div>
      ) : (
        <div className="space-y-6">
          <div className="flex justify-end">
            <button
              type="button"
              onClick={() => setBatchInput(sampleBatch)}
              className="px-3 py-2 text-xs font-medium bg-zinc-900 hover:bg-zinc-800 border border-zinc-800 text-zinc-300 rounded-xl transition-colors"
            >
              Load Sample 4-Line Log Batch
            </button>
          </div>
          <textarea
            value={batchInput}
            onChange={(e) => setBatchInput(e.target.value)}
            placeholder="Paste up to 10 traffic log lines (one packet record per line)..."
            className="w-full h-48 bg-zinc-900 border border-zinc-800 rounded-3xl p-6 text-zinc-100 font-mono text-xs focus:outline-none focus:border-emerald-500/50 transition-colors resize-none"
          />
          <button
            type="button"
            onClick={handlePredictBatch}
            disabled={isPredicting || !batchInput.trim()}
            className="w-full bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold py-4 rounded-2xl transition-all flex items-center justify-center gap-2"
          >
            {isPredicting ? <Zap className="animate-spin" size={20} /> : <Layers size={20} />}
            {isPredicting ? 'Scanning Batch...' : 'Run Batch Detection'}
          </button>

          {batchResults.length > 0 && (
            <div className="bg-zinc-900 border border-zinc-800 rounded-3xl overflow-x-auto">
              <table className="w-full text-left">
                <thead>
                  <tr className="border-b border-zinc-800 bg-zinc-800/50">
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Source</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Proto</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Verdict</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Category</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Severity</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Conf</th>
                    <th className="px-5 py-3 text-xs font-bold text-zinc-500 uppercase">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800 text-xs">
                  {batchResults.map((item, idx) => (
                    <tr key={idx} className="hover:bg-zinc-800/30">
                      <td className="px-5 py-3 font-mono text-zinc-200">{item.source_ip}</td>
                      <td className="px-5 py-3 text-zinc-400">{item.protocol}</td>
                      <td className="px-5 py-3">
                        <span
                          className={`px-2 py-0.5 font-bold rounded-md border ${
                            item.prediction === 'Attack'
                              ? 'bg-red-500/10 text-red-400 border-red-500/20'
                              : 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                          }`}
                        >
                          {item.prediction.toUpperCase()}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-zinc-300 font-mono">{item.attackCategory}</td>
                      <td className="px-5 py-3">
                        <span
                          className={`px-2 py-0.5 font-bold rounded-md border ${severityPillClass(
                            item.severity
                          )}`}
                        >
                          {item.severity}
                        </span>
                      </td>
                      <td className="px-5 py-3 font-mono text-zinc-300">
                        {Math.round(item.confidence * 100)}%
                      </td>
                      <td className="px-5 py-3">
                        {item.prediction === 'Attack' ? (
                          <button
                            type="button"
                            onClick={() => handleQuickBlockIp(item)}
                            className="text-red-400 hover:text-red-300 font-semibold flex items-center gap-1"
                          >
                            <ShieldBan size={13} />
                            Block IP
                          </button>
                        ) : (
                          <span className="text-zinc-600">-</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

const ReportsPage = ({ searchQuery }: { searchQuery: string }) => {
  const [reports, setReports] = useState<Report[]>([]);
  const [predictions, setPredictions] = useState<Prediction[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [printNotice, setPrintNotice] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const loadData = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const [reportsRes, predsRes] = await Promise.all([
          authFetch('/api/reports'),
          authFetch('/api/predictions')
        ]);
        if (!reportsRes.ok || !predsRes.ok) {
          throw new Error('Failed to load reports or prediction logs from server.');
        }
        const [reportsData, predsData] = await Promise.all([
          reportsRes.json(),
          predsRes.json()
        ]);
        if (active) {
          setReports(Array.isArray(reportsData) ? reportsData : []);
          setPredictions(Array.isArray(predsData) ? predsData : []);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : 'Failed to load reports.');
        }
      } finally {
        if (active) setIsLoading(false);
      }
    };
    loadData();
    return () => {
      active = false;
    };
  }, []);

  const query = searchQuery.trim().toLowerCase();
  const filteredReports = reports.filter((r) => {
    if (!query) return true;
    return (
      r.dataset_name.toLowerCase().includes(query) ||
      new Date(r.timestamp).toLocaleString().toLowerCase().includes(query)
    );
  });

  const filteredPredictions = predictions.filter((p) => {
    if (!query) return true;
    return (
      p.source_ip.toLowerCase().includes(query) ||
      p.dest_ip.toLowerCase().includes(query) ||
      p.protocol.toLowerCase().includes(query) ||
      p.prediction.toLowerCase().includes(query) ||
      (p.attack_category || '').toLowerCase().includes(query)
    );
  });

  const exportCsv = () => {
    const header = [
      'Type',
      'Timestamp',
      'DatasetOrSourceIP',
      'AccuracyOrProtocol',
      'F1OrPrediction',
      'ConfidenceOrSplit'
    ];
    const rows = [
      ...filteredReports.map((r) => [
        'TrainingReport',
        r.timestamp,
        r.dataset_name,
        `${(r.accuracy * 100).toFixed(2)}%`,
        `${(r.f1_score * 100).toFixed(2)}%`,
        `${r.attack_count} attacks / ${r.normal_count} normal`
      ]),
      ...filteredPredictions.map((p) => [
        'Prediction',
        p.timestamp,
        p.source_ip,
        p.protocol,
        `${p.prediction} (${p.attack_category || 'General'})`,
        `${(p.confidence * 100).toFixed(1)}%`
      ])
    ];
    const csv = [header, ...rows]
      .map((line) => line.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(','))
      .join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `intrusigen-report-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const exportPdf = () => {
    setPrintNotice(null);
    const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
    const generatedAt = new Date().toLocaleString();

    doc.setFontSize(18);
    doc.setTextColor(16, 185, 129);
    doc.text('IntrusiGen - Security & Training Audit Report', 40, 44);

    doc.setFontSize(10);
    doc.setTextColor(82, 82, 91);
    doc.text(`Generated: ${generatedAt}`, 40, 62);
    if (query) {
      doc.text(`Active Filter: "${searchQuery}"`, 40, 76);
    }

    const avgAcc =
      filteredReports.length > 0
        ? (
            (filteredReports.reduce((sum, r) => sum + (r.accuracy ?? 0), 0) /
              filteredReports.length) *
            100
          ).toFixed(2)
        : 'N/A';
    const attackCount = filteredPredictions.filter((p) => p.prediction === 'Attack').length;
    const summaryY = query ? 96 : 82;

    doc.setFontSize(11);
    doc.setTextColor(24, 24, 27);
    doc.text(
      `Training Runs: ${filteredReports.length}   |   Avg Accuracy: ${avgAcc === 'N/A' ? 'N/A' : `${avgAcc}%`}   |   Predictions: ${filteredPredictions.length} (${attackCount} Attacks)`,
      40,
      summaryY
    );

    doc.setFontSize(13);
    doc.text('Training History', 40, summaryY + 26);

    autoTable(doc, {
      startY: summaryY + 34,
      head: [['Timestamp', 'Dataset', 'Accuracy', 'Precision / Recall', 'F1 Score', 'Atk / Norm']],
      body:
        filteredReports.length > 0
          ? filteredReports.map((r) => [
              new Date(r.timestamp).toLocaleString(),
              r.dataset_name,
              `${((r.accuracy ?? 0) * 100).toFixed(2)}%`,
              `${((r.precision ?? 0) * 100).toFixed(1)}% / ${((r.recall ?? 0) * 100).toFixed(1)}%`,
              `${((r.f1_score ?? 0) * 100).toFixed(2)}%`,
              `${r.attack_count ?? 0} / ${r.normal_count ?? 0}`
            ])
          : [['No training reports recorded', '-', '-', '-', '-', '-']],
      styles: { fontSize: 8.5, cellPadding: 5 },
      headStyles: { fillColor: [16, 185, 129], textColor: [9, 9, 11] }
    });

    const lastY =
      (doc as unknown as { lastAutoTable?: { finalY?: number } }).lastAutoTable?.finalY ??
      summaryY + 90;

    doc.setFontSize(13);
    doc.setTextColor(24, 24, 27);
    doc.text('Recent Traffic Predictions', 40, lastY + 28);

    autoTable(doc, {
      startY: lastY + 36,
      head: [['Timestamp', 'Source IP', 'Protocol', 'Category', 'Prediction', 'Confidence']],
      body:
        filteredPredictions.length > 0
          ? filteredPredictions.map((p) => [
              new Date(p.timestamp).toLocaleString(),
              p.source_ip,
              p.protocol,
              p.attack_category || 'General',
              p.prediction.toUpperCase(),
              `${((p.confidence ?? 0) * 100).toFixed(1)}%`
            ])
          : [['No predictions recorded', '-', '-', '-', '-', '-']],
      styles: { fontSize: 8.5, cellPadding: 5 },
      headStyles: { fillColor: [59, 130, 246], textColor: [255, 255, 255] }
    });

    doc.save(`intrusigen-report-${new Date().toISOString().slice(0, 10)}.pdf`);
  };

  const handlePrint = () => {
    const inIframe = (() => {
      try {
        return window.self !== window.top;
      } catch {
        return true;
      }
    })();

    if (inIframe) {
      setPrintNotice(
        'Embedded previews often block browser print dialogs. Use "Download PDF" to save the report directly, or open the app in a separate tab to print.'
      );
    } else {
      setPrintNotice(null);
    }

    try {
      window.print();
    } catch {
      setPrintNotice('Browser print dialog is blocked here. Use "Download PDF" instead.');
    }
  };

  return (
    <div className="space-y-10">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-3xl font-bold text-zinc-100">Reports &amp; Audit Logs</h2>
          <p className="text-zinc-400">
            {query
              ? `Filtered by "${searchQuery}"`
              : 'Training evaluations and real-time traffic prediction logs.'}
          </p>
        </div>
        <div className="flex flex-wrap gap-3 print:hidden">
          <button
            type="button"
            onClick={exportCsv}
            className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-medium px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center gap-2"
          >
            <Download size={16} />
            Export CSV
          </button>
          <button
            type="button"
            onClick={exportPdf}
            className="bg-emerald-500 hover:bg-emerald-600 text-zinc-950 font-bold px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center gap-2"
          >
            <FileText size={16} />
            Download PDF
          </button>
          <button
            type="button"
            onClick={handlePrint}
            className="bg-zinc-800 hover:bg-zinc-700 text-zinc-100 font-medium px-4 py-2.5 rounded-xl text-sm transition-colors flex items-center gap-2"
          >
            <Printer size={16} />
            Print
          </button>
        </div>
      </div>

      {printNotice && (
        <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-sm flex items-center justify-between gap-3 print:hidden">
          <div className="flex items-center gap-3">
            <AlertTriangle size={18} className="shrink-0" />
            <span>{printNotice}</span>
          </div>
          <button
            type="button"
            onClick={() => setPrintNotice(null)}
            className="text-amber-300 hover:text-amber-100 p-1"
            aria-label="Dismiss print notice"
          >
            <X size={16} />
          </button>
        </div>
      )}

      {error && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>{error}</span>
        </div>
      )}

      <div className="space-y-6">
        <h3 className="text-2xl font-bold text-zinc-100 flex items-center gap-2">
          <FileText className="text-emerald-500" size={24} />
          Training History
        </h3>
        <div className="bg-zinc-900 border border-zinc-800 rounded-3xl overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-zinc-800 bg-zinc-800/50">
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Timestamp
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Dataset
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Accuracy
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Precision / Recall
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  F1 Score
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Split (Atk / Norm)
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800">
              {filteredReports.map((report) => (
                <tr key={report.id} className="hover:bg-zinc-800/30 transition-colors">
                  <td className="px-6 py-4 text-zinc-300 font-mono text-sm">
                    {new Date(report.timestamp).toLocaleString()}
                  </td>
                  <td className="px-6 py-4 text-zinc-100">{report.dataset_name}</td>
                  <td className="px-6 py-4 text-emerald-400 font-mono">
                    {((report.accuracy ?? 0) * 100).toFixed(2)}%
                  </td>
                  <td className="px-6 py-4 text-zinc-300 font-mono text-sm">
                    {((report.precision ?? 0) * 100).toFixed(1)}% /{' '}
                    {((report.recall ?? 0) * 100).toFixed(1)}%
                  </td>
                  <td className="px-6 py-4 text-zinc-300 font-mono">
                    {((report.f1_score ?? 0) * 100).toFixed(2)}%
                  </td>
                  <td className="px-6 py-4 text-zinc-400 font-mono text-sm">
                    {report.attack_count ?? 0} / {report.normal_count ?? 0}
                  </td>
                </tr>
              ))}
              {!isLoading && filteredReports.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-12 text-center text-zinc-500">
                    No training reports found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div className="space-y-6">
        <h3 className="text-2xl font-bold text-zinc-100 flex items-center gap-2">
          <Activity className="text-blue-500" size={24} />
          Recent Predictions
        </h3>
        <div className="bg-zinc-900 border border-zinc-800 rounded-3xl overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-zinc-800 bg-zinc-800/50">
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Timestamp
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Source IP
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Protocol
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Category
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Prediction
                </th>
                <th className="px-6 py-4 text-xs font-bold text-zinc-500 uppercase tracking-wider">
                  Confidence
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-zinc-800">
              {filteredPredictions.map((pred) => (
                <tr key={pred.id} className="hover:bg-zinc-800/30 transition-colors">
                  <td className="px-6 py-4 text-zinc-300 font-mono text-sm">
                    {new Date(pred.timestamp).toLocaleString()}
                  </td>
                  <td className="px-6 py-4 text-zinc-100 font-mono">{pred.source_ip}</td>
                  <td className="px-6 py-4 text-zinc-400">{pred.protocol}</td>
                  <td className="px-6 py-4 text-zinc-300 font-mono text-xs">
                    {pred.attack_category || 'General'}
                  </td>
                  <td className="px-6 py-4">
                    <span
                      className={`px-2 py-1 text-xs font-bold rounded-md border ${
                        pred.prediction === 'Attack'
                          ? 'bg-red-500/10 text-red-500 border-red-500/20'
                          : 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20'
                      }`}
                    >
                      {pred.prediction.toUpperCase()}
                    </span>
                  </td>
                  <td className="px-6 py-4 text-zinc-300 font-mono">
                    {((pred.confidence ?? 0) * 100).toFixed(1)}%
                  </td>
                </tr>
              ))}
              {!isLoading && filteredPredictions.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-6 py-12 text-center text-zinc-500">
                    No recent predictions.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

const SettingsPage = ({
  settings,
  onSaveSettings,
  onDataCleared
}: {
  settings: AppSettings;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onDataCleared: () => void;
}) => {
  const [confidenceThreshold, setConfidenceThreshold] = useState(settings.confidenceThreshold);
  const [autoSavePredictions, setAutoSavePredictions] = useState(settings.autoSavePredictions);
  const [autoCreateAlerts, setAutoCreateAlerts] = useState(settings.autoCreateAlerts);
  const [defaultProtocol, setDefaultProtocol] = useState(settings.defaultProtocol);
  const [isSaving, setIsSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState<'predictions' | 'reports' | null>(null);

  useEffect(() => {
    setConfidenceThreshold(settings.confidenceThreshold);
    setAutoSavePredictions(settings.autoSavePredictions);
    setAutoCreateAlerts(settings.autoCreateAlerts);
    setDefaultProtocol(settings.defaultProtocol);
  }, [settings]);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setIsSaving(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      await onSaveSettings({
        confidenceThreshold,
        autoSavePredictions,
        autoCreateAlerts,
        defaultProtocol
      });
      setStatusMsg('Settings saved successfully.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save settings.');
    } finally {
      setIsSaving(false);
    }
  };

  const handleClearData = async (target: 'predictions' | 'reports') => {
    setErrorMsg(null);
    setStatusMsg(null);
    try {
      const res = await authFetch(`/api/${target}`, { method: 'DELETE' });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(payload?.error || `Failed to clear ${target}.`);
      }
      setConfirmClear(null);
      setStatusMsg(`Cleared ${payload.deleted ?? 0} ${target} record(s).`);
      onDataCleared();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : `Failed to clear ${target}.`);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-8">
      <div className="space-y-2">
        <h2 className="text-3xl font-bold text-zinc-100">System Settings</h2>
        <p className="text-zinc-400">
          Configure detection thresholds, incident escalation rules, and stored audit logs.
        </p>
      </div>

      {statusMsg && (
        <div className="p-4 rounded-2xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-sm flex items-center gap-3">
          <CheckCircle2 size={18} className="shrink-0" />
          <span>{statusMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="p-4 rounded-2xl bg-red-500/10 border border-red-500/20 text-red-400 text-sm flex items-center gap-3">
          <AlertTriangle size={18} className="shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      <form
        onSubmit={handleSave}
        className="bg-zinc-900/50 border border-zinc-800 rounded-3xl p-8 space-y-6"
      >
        <div className="space-y-3">
          <div className="flex justify-between items-center">
            <label htmlFor="confidence-slider" className="text-sm font-medium text-zinc-200">
              High-Confidence Alert Threshold
            </label>
            <span className="font-mono text-emerald-400 text-sm">
              {Math.round(confidenceThreshold * 100)}%
            </span>
          </div>
          <input
            id="confidence-slider"
            type="range"
            min={0.5}
            max={0.99}
            step={0.01}
            value={confidenceThreshold}
            onChange={(e) => setConfidenceThreshold(Number(e.target.value))}
            className="w-full accent-emerald-500 cursor-pointer"
          />
          <p className="text-xs text-zinc-500">
            Predictions meeting this score are flagged as High Confidence and can trigger automatic incident alerts.
          </p>
        </div>

        <div className="flex items-center justify-between py-4 border-t border-zinc-800">
          <div>
            <div className="text-sm font-medium text-zinc-200">Auto-Save Prediction Logs</div>
            <div className="text-xs text-zinc-500">
              Automatically record real-time packet scans to your audit history.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={autoSavePredictions}
            onClick={() => setAutoSavePredictions((v) => !v)}
            className={`w-12 h-6 rounded-full transition-colors p-1 ${
              autoSavePredictions ? 'bg-emerald-500' : 'bg-zinc-700'
            }`}
          >
            <div
              className={`w-4 h-4 rounded-full bg-white transition-transform ${
                autoSavePredictions ? 'translate-x-6' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        <div className="flex items-center justify-between py-4 border-y border-zinc-800">
          <div>
            <div className="text-sm font-medium text-zinc-200">Auto-Escalate Incident Alerts</div>
            <div className="text-xs text-zinc-500">
              Create an Open incident alert automatically when a high-confidence attack is detected.
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={autoCreateAlerts}
            onClick={() => setAutoCreateAlerts((v) => !v)}
            className={`w-12 h-6 rounded-full transition-colors p-1 ${
              autoCreateAlerts ? 'bg-emerald-500' : 'bg-zinc-700'
            }`}
          >
            <div
              className={`w-4 h-4 rounded-full bg-white transition-transform ${
                autoCreateAlerts ? 'translate-x-6' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        <div className="space-y-2">
          <label htmlFor="default-protocol" className="text-sm font-medium text-zinc-200 block">
            Fallback Network Protocol
          </label>
          <select
            id="default-protocol"
            value={defaultProtocol}
            onChange={(e) => setDefaultProtocol(e.target.value)}
            className="w-full bg-zinc-950 border border-zinc-800 rounded-xl px-4 py-2.5 text-sm text-zinc-100 focus:outline-none focus:border-emerald-500/50"
          >
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="HTTP">HTTP</option>
            <option value="DNS">DNS</option>
          </select>
        </div>

        <button
          type="submit"
          disabled={isSaving}
          className="bg-emerald-500 hover:bg-emerald-600 disabled:opacity-50 text-zinc-950 font-bold px-6 py-3 rounded-xl transition-colors"
        >
          {isSaving ? 'Saving...' : 'Save Preferences'}
        </button>
      </form>

      <div className="bg-zinc-900/50 border border-zinc-800 rounded-3xl p-8 space-y-6">
        <div>
          <h3 className="text-lg font-bold text-zinc-100">Audit Data Management</h3>
          <p className="text-xs text-zinc-500 mt-1">
            Remove stored prediction logs or training reports from your workspace.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="p-4 rounded-2xl bg-zinc-950/60 border border-zinc-800 space-y-3">
            <div className="text-sm font-medium text-zinc-200">Prediction Logs</div>
            {confirmClear === 'predictions' ? (
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => handleClearData('predictions')}
                  className="px-3 py-1.5 bg-red-500 hover:bg-red-600 text-white text-xs font-bold rounded-lg"
                >
                  Confirm Delete
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(null)}
                  className="px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs rounded-lg"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear('predictions')}
                className="flex items-center gap-2 text-xs font-medium text-red-400 hover:text-red-300"
              >
                <Trash2 size={14} />
                Clear Prediction Logs
              </button>
            )}
          </div>

          <div className="p-4 rounded-2xl bg-zinc-950/60 border border-zinc-800 space-y-3">
            <div className="text-sm font-medium text-zinc-200">Training Reports</div>
            {confirmClear === 'reports' ? (
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => handleClearData('reports')}
                  className="px-3 py-1.5 bg-red-500 hover:bg-red-600 text-white text-xs font-bold rounded-lg"
                >
                  Confirm Delete
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClear(null)}
                  className="px-3 py-1.5 bg-zinc-800 hover:bg-zinc-700 text-zinc-300 text-xs rounded-lg"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmClear('reports')}
                className="flex items-center gap-2 text-xs font-medium text-red-400 hover:text-red-300"
              >
                <Trash2 size={14} />
                Clear Training Reports
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

// --- Main App ---

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null);

  const [activeTab, setActiveTab] = useState('home');
  const [dataset, setDataset] = useState<{
    id?: number;
    stats: DatasetStats;
    name: string;
  } | null>(null);
  const [savedDatasets, setSavedDatasets] = useState<SavedDataset[]>([]);
  const [metrics, setMetrics] = useState<TrainingMetrics | null>(null);
  const [overviewStats, setOverviewStats] = useState<OverviewStats | null>(null);
  const [settings, setSettings] = useState<AppSettings>({
    confidenceThreshold: 0.75,
    autoSavePredictions: true,
    autoCreateAlerts: true,
    defaultProtocol: 'TCP'
  });
  const [searchQuery, setSearchQuery] = useState('');
  const [isSidebarOpen, setIsSidebarOpen] = useState(true);
  const [isLoadingSample, setIsLoadingSample] = useState(false);

  const handleSignOut = () => {
    setSessionToken(null);
    setUser(null);
    setActiveTab('home');
  };

  const refreshStats = useCallback(async () => {
    if (!user) return;
    try {
      const res = await authFetch('/api/stats');
      if (res.ok) {
        const data = await res.json();
        setOverviewStats(data);
      }
    } catch {
      // Ignore transient background refresh errors
    }
  }, [user]);

  const loadSettings = useCallback(async () => {
    if (!user) return;
    try {
      const res = await authFetch('/api/settings');
      if (res.ok) {
        const data = await res.json();
        setSettings(data);
      }
    } catch {
      // Keep default settings if fetch fails
    }
  }, [user]);

  const loadSavedDatasets = useCallback(async () => {
    if (!user) return;
    try {
      const res = await authFetch('/api/datasets');
      if (res.ok) {
        const list = (await res.json()) as SavedDataset[];
        setSavedDatasets(Array.isArray(list) ? list : []);
        if (Array.isArray(list) && list.length > 0) {
          setDataset((current) =>
            current ?? {
              id: list[0].id,
              name: list[0].name,
              stats: {
                rowCount: list[0].rowCount,
                colCount: list[0].colCount,
                classDistribution: list[0].classDistribution,
                featureImportance: list[0].featureImportance,
                summary: list[0].summary
              }
            }
          );
        }
      }
    } catch {
      // Ignore dataset list fetch errors
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshStats();
      loadSettings();
      loadSavedDatasets();
    } else {
      setOverviewStats(null);
      setSavedDatasets([]);
      setDataset(null);
      setMetrics(null);
    }
  }, [user, refreshStats, loadSettings, loadSavedDatasets]);

  const persistDatasetProfile = async (data: {
    stats: DatasetStats;
    name: string;
  }) => {
    try {
      const res = await authFetch('/api/datasets', {
        method: 'POST',
        body: JSON.stringify({
          name: data.name,
          rowCount: data.stats.rowCount,
          colCount: data.stats.colCount,
          classDistribution: data.stats.classDistribution,
          featureImportance: data.stats.featureImportance,
          summary: data.stats.summary ?? null
        })
      });
      if (res.ok) {
        const saved = (await res.json()) as SavedDataset;
        setSavedDatasets((prev) => [saved, ...prev]);
        setDataset({ id: saved.id, stats: data.stats, name: data.name });
        await refreshStats();
        return;
      }
    } catch {
      // Still keep dataset active in state
    }
    setDataset({ stats: data.stats, name: data.name });
  };

  const handleUpload = async (data: { stats: DatasetStats; name: string }) => {
    setMetrics(null);
    await persistDatasetProfile(data);
    setActiveTab('dashboard');
  };

  const handleLoadSampleDataset = async () => {
    setIsLoadingSample(true);
    try {
      const parsed = Papa.parse<Record<string, unknown>>(SAMPLE_UNSW_NB15_CSV, {
        header: true,
        skipEmptyLines: true
      });
      const stats = await analyzeCsvRowsWithFallbackSummary(
        parsed.data,
        parsed.meta?.fields
      );
      setMetrics(null);
      await persistDatasetProfile({ stats, name: 'UNSW_NB15_sample.csv' });
      if (activeTab === 'upload') {
        setActiveTab('dashboard');
      }
    } finally {
      setIsLoadingSample(false);
    }
  };

  const handleSelectSavedDataset = (ds: SavedDataset) => {
    setDataset({
      id: ds.id,
      name: ds.name,
      stats: {
        rowCount: ds.rowCount,
        colCount: ds.colCount,
        classDistribution: ds.classDistribution,
        featureImportance: ds.featureImportance,
        summary: ds.summary
      }
    });
    setMetrics(null);
  };

  const handleDeleteSavedDataset = async (id: number) => {
    try {
      const res = await authFetch(`/api/datasets/${id}`, { method: 'DELETE' });
      if (res.ok) {
        setSavedDatasets((prev) => prev.filter((item) => item.id !== id));
        if (dataset?.id === id) {
          setDataset(null);
        }
        await refreshStats();
      }
    } catch {
      // Ignore delete error
    }
  };

  const handleTrainingComplete = async (m: TrainingMetrics) => {
    setMetrics(m);
    const totalRows = typeof dataset?.stats?.rowCount === 'number' ? dataset.stats.rowCount : 0;
    const res = await authFetch('/api/reports', {
      method: 'POST',
      body: JSON.stringify({
        accuracy: m.accuracy,
        precision: m.precision,
        recall: m.recall,
        f1_score: m.f1_score,
        attack_count: Math.floor(totalRows * 0.3),
        normal_count: Math.floor(totalRows * 0.7),
        gan_samples_generated: m.ganSamplesGenerated,
        training_time: m.trainingTime,
        dataset_name: dataset?.name || 'dataset.csv'
      })
    });
    if (!res.ok) {
      const payload = await res.json().catch(() => ({}));
      throw new Error(payload?.error || 'Failed to save training report.');
    }
    await refreshStats();
  };

  const handleSaveSettings = async (next: AppSettings) => {
    const res = await authFetch('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(next)
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload?.error || 'Failed to save settings.');
    }
    setSettings(payload);
  };

  const handleSearchKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' && activeTab !== 'reports') {
      setActiveTab('reports');
    }
  };

  if (!user) {
    return <AuthGate onAuthenticated={(authenticatedUser) => setUser(authenticatedUser)} />;
  }

  const renderContent = () => {
    switch (activeTab) {
      case 'home':
        return <HomePage overviewStats={overviewStats} onNavigate={setActiveTab} />;
      case 'upload':
        return (
          <UploadPage
            onUpload={handleUpload}
            onLoadSample={handleLoadSampleDataset}
            isLoadingSample={isLoadingSample}
          />
        );
      case 'dashboard':
        return (
          <DashboardPage
            stats={dataset?.stats ?? null}
            datasetName={dataset?.name ?? ''}
            savedDatasets={savedDatasets}
            activeDatasetId={dataset?.id ?? null}
            onSelectDataset={handleSelectSavedDataset}
            onDeleteDataset={handleDeleteSavedDataset}
            onStartTraining={() => setActiveTab('training')}
            onLoadSample={handleLoadSampleDataset}
            onNavigateUpload={() => setActiveTab('upload')}
            isLoadingSample={isLoadingSample}
          />
        );
      case 'training':
        return (
          <TrainingPage
            stats={dataset?.stats ?? null}
            datasetName={dataset?.name ?? ''}
            savedDatasets={savedDatasets}
            activeDatasetId={dataset?.id ?? null}
            onSelectDataset={handleSelectSavedDataset}
            onDeleteDataset={handleDeleteSavedDataset}
            latestMetrics={metrics}
            onTrainingComplete={handleTrainingComplete}
            onViewReports={() => setActiveTab('reports')}
            onLoadSample={handleLoadSampleDataset}
            onNavigateUpload={() => setActiveTab('upload')}
            isLoadingSample={isLoadingSample}
          />
        );
      case 'detection':
        return <DetectionPage settings={settings} onPredictionSaved={refreshStats} />;
      case 'incidents':
        return <ThreatConsolePage onDataChanged={refreshStats} />;
      case 'reports':
        return <ReportsPage searchQuery={searchQuery} />;
      case 'settings':
        return (
          <SettingsPage
            settings={settings}
            onSaveSettings={handleSaveSettings}
            onDataCleared={refreshStats}
          />
        );
      default:
        return <HomePage overviewStats={overviewStats} onNavigate={setActiveTab} />;
    }
  };

  return (
    <div className="min-h-screen bg-zinc-950 text-zinc-100 font-sans selection:bg-emerald-500/30">
      {/* Sidebar */}
      <aside
        className={`fixed top-0 left-0 h-full bg-zinc-900 border-r border-zinc-800 transition-all duration-300 z-50 print:hidden flex flex-col justify-between ${
          isSidebarOpen ? 'w-64' : 'w-20'
        }`}
      >
        <div>
          <div className="p-6 flex items-center gap-3 mb-4">
            <div className="p-2 bg-emerald-500 rounded-xl shrink-0">
              <Shield size={24} className="text-zinc-950" />
            </div>
            {isSidebarOpen && <span className="text-xl font-bold tracking-tight">IntrusiGen</span>}
          </div>

          <nav className="px-4 space-y-1.5">
            <SidebarItem
              icon={Activity}
              label={isSidebarOpen ? 'Overview' : ''}
              active={activeTab === 'home'}
              onClick={() => setActiveTab('home')}
            />
            <SidebarItem
              icon={Upload}
              label={isSidebarOpen ? 'Upload Dataset' : ''}
              active={activeTab === 'upload'}
              onClick={() => setActiveTab('upload')}
            />
            <SidebarItem
              icon={BarChart3}
              label={isSidebarOpen ? 'Visualization' : ''}
              active={activeTab === 'dashboard'}
              onClick={() => setActiveTab('dashboard')}
            />
            <SidebarItem
              icon={Cpu}
              label={isSidebarOpen ? 'Model Training' : ''}
              active={activeTab === 'training'}
              onClick={() => setActiveTab('training')}
            />
            <SidebarItem
              icon={Zap}
              label={isSidebarOpen ? 'Real-Time Detection' : ''}
              active={activeTab === 'detection'}
              onClick={() => setActiveTab('detection')}
            />
            <SidebarItem
              icon={Siren}
              label={isSidebarOpen ? 'Incident Triage' : ''}
              active={activeTab === 'incidents'}
              badge={overviewStats?.openAlerts}
              onClick={() => setActiveTab('incidents')}
            />
            <SidebarItem
              icon={FileText}
              label={isSidebarOpen ? 'Reports' : ''}
              active={activeTab === 'reports'}
              onClick={() => setActiveTab('reports')}
            />
          </nav>
        </div>

        <div className="p-4 space-y-2 border-t border-zinc-800/80">
          <SidebarItem
            icon={Settings}
            label={isSidebarOpen ? 'Settings' : ''}
            active={activeTab === 'settings'}
            onClick={() => setActiveTab('settings')}
          />
          {isSidebarOpen && (
            <div className="px-4 py-2 flex items-center justify-between gap-2 text-xs text-zinc-400">
              <span className="truncate font-mono">{user.username}</span>
              <button
                type="button"
                onClick={handleSignOut}
                className="text-zinc-400 hover:text-red-400 p-1 rounded-lg shrink-0"
                title="Sign out"
                aria-label="Sign out"
              >
                <LogOut size={15} />
              </button>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content */}
      <main className={`transition-all duration-300 print:ml-0 ${isSidebarOpen ? 'ml-64' : 'ml-20'}`}>
        <header className="h-20 border-b border-zinc-800 flex items-center justify-between px-8 sticky top-0 bg-zinc-950/80 backdrop-blur-md z-40 print:hidden">
          <button
            onClick={() => setIsSidebarOpen(!isSidebarOpen)}
            className="p-2 hover:bg-zinc-800 rounded-lg text-zinc-400"
            aria-label="Toggle sidebar"
          >
            {isSidebarOpen ? <X size={20} /> : <Menu size={20} />}
          </button>

          <div className="flex items-center gap-4">
            <div className="relative hidden md:block">
              <Search
                className="absolute left-3 top-1/2 -translate-y-1/2 text-zinc-500"
                size={16}
              />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={handleSearchKeyDown}
                placeholder="Search logs... (Enter)"
                className="bg-zinc-900 border border-zinc-800 rounded-xl py-2 pl-10 pr-8 text-sm focus:outline-none focus:border-zinc-700 transition-colors"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300"
                  aria-label="Clear search"
                >
                  <X size={14} />
                </button>
              )}
            </div>
            <button
              type="button"
              onClick={handleSignOut}
              className="md:hidden p-2 hover:bg-zinc-800 rounded-lg text-zinc-400 hover:text-red-400"
              aria-label="Sign out"
            >
              <LogOut size={18} />
            </button>
          </div>
        </header>

        <div className="p-8 max-w-7xl mx-auto">
          <AnimatePresence mode="wait">
            <motion.div
              key={activeTab}
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -10 }}
              transition={{ duration: 0.2 }}
            >
              {renderContent()}
            </motion.div>
          </AnimatePresence>
        </div>
      </main>
    </div>
  );
}
