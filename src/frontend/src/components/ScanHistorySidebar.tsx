import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import {
  classificationColor,
  classificationLabel,
  getThreatLevel,
} from "@/types/threat";
import type { ThreatAnalysisResult, ThreatLevel } from "@/types/threat";
import { Clock, Trash2 } from "lucide-react";

const DOT_COLORS: Record<ThreatLevel, string> = {
  safe: "bg-chart-1",
  suspicious: "bg-chart-4",
  warning: "bg-chart-3",
  critical: "bg-destructive",
};

interface HistoryItemProps {
  item: ThreatAnalysisResult;
  idx: number;
  active: boolean;
  onSelect: () => void;
}

function HistoryItem({ item, idx, active, onSelect }: HistoryItemProps) {
  const score = Number(item.threatScore);
  const level = getThreatLevel(score);
  const classification = item.classification as string;
  const ts = new Date(Number(item.timestamp) / 1_000_000);

  return (
    <button
      type="button"
      onClick={onSelect}
      className={`scan-card w-full text-left flex items-center gap-3 ${active ? "border-accent/60 bg-accent/5" : ""}`}
      data-ocid={`history.item.${idx + 1}`}
    >
      <span className={`w-2 h-2 rounded-full shrink-0 ${DOT_COLORS[level]}`} />
      <div className="min-w-0 flex-1">
        <div className="flex items-center justify-between gap-1">
          <span
            className={`text-xs font-display font-semibold ${classificationColor(classification)}`}
          >
            {classificationLabel(classification)}
          </span>
          <span className="text-xs text-muted-foreground font-mono">
            {score}%
          </span>
        </div>
        <p className="text-xs text-muted-foreground truncate mt-0.5">
          {ts.toLocaleDateString()}{" "}
          {ts.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
        </p>
      </div>
    </button>
  );
}

interface ScanHistorySidebarProps {
  history: ThreatAnalysisResult[];
  isLoading: boolean;
  isClearing: boolean;
  activeResult: ThreatAnalysisResult | null;
  onSelect: (item: ThreatAnalysisResult) => void;
  onClear: () => void;
}

export function ScanHistorySidebar({
  history,
  isLoading,
  isClearing,
  activeResult,
  onSelect,
  onClear,
}: ScanHistorySidebarProps) {
  return (
    <aside
      className="w-72 shrink-0 hidden lg:flex flex-col gap-3"
      data-ocid="history.panel"
    >
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Clock className="w-4 h-4 text-muted-foreground" />
          <span className="text-sm font-display font-semibold text-foreground">
            Scan History
          </span>
          {history.length > 0 && (
            <Badge variant="secondary" className="text-xs">
              {history.length}
            </Badge>
          )}
        </div>
        {history.length > 0 && (
          <Button
            variant="ghost"
            size="icon"
            className="w-7 h-7 text-muted-foreground hover:text-destructive"
            onClick={onClear}
            disabled={isClearing}
            title="Clear history"
            data-ocid="history.clear_button"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </Button>
        )}
      </div>

      <div className="rounded-xl border border-border bg-card flex-1 overflow-hidden">
        <ScrollArea className="h-[calc(100vh-200px)]">
          <div className="p-3 space-y-1.5">
            {isLoading && (
              <div className="space-y-2" data-ocid="history.loading_state">
                {[1, 2, 3].map((i) => (
                  <Skeleton key={i} className="h-12 w-full rounded-lg" />
                ))}
              </div>
            )}

            {!isLoading && history.length === 0 && (
              <div className="py-8 text-center" data-ocid="history.empty_state">
                <Clock className="w-6 h-6 text-muted-foreground/30 mx-auto mb-2" />
                <p className="text-xs text-muted-foreground">No scans yet</p>
              </div>
            )}

            {!isLoading &&
              history
                .slice(0, 20)
                .map((item, i) => (
                  <HistoryItem
                    key={`${Number(item.timestamp)}-${i}`}
                    item={item}
                    idx={i}
                    active={activeResult === item}
                    onSelect={() => onSelect(item)}
                  />
                ))}
          </div>
        </ScrollArea>
      </div>
    </aside>
  );
}
