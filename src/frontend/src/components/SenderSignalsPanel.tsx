import { Separator } from "@/components/ui/separator";
import type { SenderSignals } from "@/types/threat";
import { CheckCircle2, Shield, XCircle } from "lucide-react";

interface SignalRowProps {
  label: string;
  ok: boolean;
}

function SignalRow({ label, ok }: SignalRowProps) {
  return (
    <div
      className="flex items-center justify-between py-1.5"
      data-ocid={`sender_signals.${label.toLowerCase()}_row`}
    >
      <span className="text-xs text-muted-foreground font-mono uppercase tracking-wider">
        {label}
      </span>
      {ok ? (
        <span className="flex items-center gap-1 text-xs text-chart-1 font-mono">
          <CheckCircle2 className="w-3.5 h-3.5" /> Pass
        </span>
      ) : (
        <span className="flex items-center gap-1 text-xs text-destructive font-mono">
          <XCircle className="w-3.5 h-3.5" /> Fail
        </span>
      )}
    </div>
  );
}

interface DomainTrustBarProps {
  score: number;
}

function DomainTrustBar({ score }: DomainTrustBarProps) {
  const color =
    score >= 70 ? "bg-chart-1" : score >= 40 ? "bg-chart-2" : "bg-destructive";

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <span className="text-xs text-muted-foreground font-mono uppercase tracking-wider">
          Domain Trust
        </span>
        <span className="text-xs font-mono text-foreground">{score}/100</span>
      </div>
      <div
        className="h-1.5 rounded-full bg-muted overflow-hidden"
        data-ocid="sender_signals.domain_trust_bar"
      >
        <div
          className={`h-full rounded-full transition-all duration-700 ${color}`}
          style={{ width: `${score}%` }}
        />
      </div>
    </div>
  );
}

interface SenderSignalsPanelProps {
  signals: SenderSignals;
}

export function SenderSignalsPanel({ signals }: SenderSignalsPanelProps) {
  const domainTrust = Number(signals.domainTrust);

  return (
    <div
      className="rounded-lg border border-border bg-card p-4"
      data-ocid="sender_signals.panel"
    >
      <div className="flex items-center gap-2 mb-3">
        <Shield className="w-4 h-4 text-accent" />
        <span className="text-sm font-display font-semibold text-foreground">
          Sender Authentication
        </span>
      </div>

      <div className="space-y-0.5">
        <SignalRow label="SPF" ok={signals.spf} />
        <SignalRow label="DKIM" ok={signals.dkim} />
        <SignalRow label="DMARC" ok={signals.dmarc} />
      </div>

      <Separator className="my-3" />

      <DomainTrustBar score={domainTrust} />
    </div>
  );
}
