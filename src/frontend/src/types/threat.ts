// Re-export backend types with frontend-friendly aliases
export type {
  ThreatAnalysisResult,
  FlaggedLink,
  SenderSignals,
} from "../backend.d";
export { BlockStatus, Classification } from "../backend.d";

// Frontend-only derived types
export type ThreatLevel = "safe" | "suspicious" | "warning" | "critical";

export function getThreatLevel(score: bigint | number): ThreatLevel {
  const n = typeof score === "bigint" ? Number(score) : score;
  if (n >= 75) return "critical";
  if (n >= 50) return "warning";
  if (n >= 25) return "suspicious";
  return "safe";
}

export function getThreatLevelClass(level: ThreatLevel): string {
  switch (level) {
    case "safe":
      return "threat-safe";
    case "suspicious":
      return "threat-suspicious";
    case "warning":
      return "threat-warning";
    case "critical":
      return "threat-alert";
  }
}

export function classificationLabel(c: string): string {
  switch (c) {
    case "Phishing":
      return "Phishing";
    case "Spam":
      return "Spam";
    case "Suspicious":
      return "Suspicious";
    case "Safe":
      return "Safe";
    default:
      return c;
  }
}

export function classificationColor(c: string): string {
  switch (c) {
    case "Phishing":
      return "text-destructive";
    case "Spam":
      return "text-chart-3";
    case "Suspicious":
      return "text-chart-4";
    case "Safe":
      return "text-chart-1";
    default:
      return "text-muted-foreground";
  }
}
