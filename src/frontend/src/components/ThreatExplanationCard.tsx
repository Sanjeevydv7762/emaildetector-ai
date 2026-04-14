import { AlertTriangle, ChevronRight, ShieldCheck } from "lucide-react";

interface ThreatExplanationCardProps {
  explanation: string;
  indicators: string[];
}

export function ThreatExplanationCard({
  explanation,
  indicators,
}: ThreatExplanationCardProps) {
  return (
    <div
      className="rounded-lg border border-border bg-card p-4 space-y-3"
      data-ocid="threat_explanation.card"
    >
      {/* Explanation */}
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="w-4 h-4 text-chart-3 shrink-0 mt-0.5" />
        <div>
          <h3 className="text-sm font-display font-semibold text-foreground mb-1">
            Threat Analysis
          </h3>
          <p className="text-sm text-muted-foreground leading-relaxed">
            {explanation}
          </p>
        </div>
      </div>

      {/* Indicators */}
      <div className="border-t border-border pt-3">
        <h4 className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2">
          Detected Indicators
        </h4>
        {indicators.length === 0 ? (
          <div
            className="flex items-center gap-2 text-xs text-chart-1"
            data-ocid="threat_explanation.no_indicators"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            No threat indicators detected
          </div>
        ) : (
          <ul
            className="space-y-1.5"
            data-ocid="threat_explanation.indicators_list"
          >
            {indicators.map((ind) => (
              <li
                key={ind}
                className="flex items-start gap-2 text-xs text-foreground/80"
              >
                <ChevronRight className="w-3.5 h-3.5 mt-0.5 text-chart-3 shrink-0" />
                <span>{ind}</span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
