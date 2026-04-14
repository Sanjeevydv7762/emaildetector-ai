import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { AlertTriangle, Cpu, Mail, Shield, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { useClearHistory, useScanHistory } from "./hooks/use-scan-history";
import { useThreatAnalysis } from "./hooks/use-threat-analysis";
import {
  classificationColor,
  classificationLabel,
  getThreatLevel,
  getThreatLevelClass,
} from "./types/threat";
import type { ThreatAnalysisResult } from "./types/threat";

import { FlaggedLinksPanel } from "./components/FlaggedLinksPanel";
import { ScanHistorySidebar } from "./components/ScanHistorySidebar";
import { SenderSignalsPanel } from "./components/SenderSignalsPanel";
import { ThreatExplanationCard } from "./components/ThreatExplanationCard";
import { ThreatScoreGauge } from "./components/ThreatScoreGauge";

// ─── Sample email for testing ─────────────────────────────────────────────────

const SAMPLE_EMAIL = `From: security-alert@paypa1-secure.com
To: user@example.com
Subject: URGENT: Your account has been compromised - Verify NOW

Dear Valued Customer,

We have detected suspicious activity on your PayPal account.
Your account has been temporarily limited.

To restore full access, click the link below IMMEDIATELY:
http://paypal-account-restore.suspicious-domain.ru/verify?token=abc123

You must verify within 24 hours or your account will be permanently suspended.

Also check this: https://bit.ly/3xHkR9q

Please also confirm your details at: http://update-info.malicious-site.com/login

Thank you,
PayPal Security Team

© 2024 PayPal Holdings, Inc.`;

// ─── Analysis Result View ─────────────────────────────────────────────────────

function AnalysisResult({ result }: { result: ThreatAnalysisResult }) {
  const score = Number(result.threatScore);
  const level = getThreatLevel(score);
  const levelClass = getThreatLevelClass(level);
  const classification = result.classification as string;

  return (
    <div className="space-y-4" data-ocid="analysis_result.panel">
      {/* Score + Classification Header */}
      <div className={`rounded-xl p-5 ${levelClass}`}>
        <div className="flex flex-col sm:flex-row items-center gap-6">
          <ThreatScoreGauge score={score} classification={classification} />
          <div className="min-w-0 flex-1 text-center sm:text-left">
            <p
              className={`text-2xl font-display font-bold mb-1 ${classificationColor(classification)}`}
            >
              {classificationLabel(classification)}
            </p>
            <p className="text-sm text-muted-foreground">
              Threat score:{" "}
              <span
                className={`font-mono font-bold ${classificationColor(classification)}`}
              >
                {score}%
              </span>
            </p>
          </div>
        </div>
      </div>

      {/* Explanation */}
      <ThreatExplanationCard
        explanation={result.threatExplanation}
        indicators={result.indicators}
      />

      {/* Sender Signals */}
      <SenderSignalsPanel signals={result.senderSignals} />

      {/* Flagged Links */}
      <FlaggedLinksPanel links={result.flaggedLinks} />
    </div>
  );
}

// ─── Main App ─────────────────────────────────────────────────────────────────

export default function App() {
  const [emailContent, setEmailContent] = useState("");
  const [activeResult, setActiveResult] = useState<ThreatAnalysisResult | null>(
    null,
  );

  const { mutate: analyze, isPending, isError } = useThreatAnalysis();
  const { data: history = [], isLoading: historyLoading } = useScanHistory();
  const { mutate: clearHistory, isPending: clearing } = useClearHistory();

  function handleAnalyze() {
    if (!emailContent.trim()) {
      toast.error("Please paste an email to analyze.");
      return;
    }
    analyze(emailContent, {
      onSuccess: (result) => {
        setActiveResult(result);
        toast.success("Analysis complete.");
      },
      onError: () => {
        toast.error("Analysis failed. Please try again.");
      },
    });
  }

  function handleSample() {
    setEmailContent(SAMPLE_EMAIL);
    setActiveResult(null);
  }

  function handleClear() {
    clearHistory(undefined, {
      onSuccess: () => {
        toast.success("History cleared.");
        setActiveResult(null);
      },
    });
  }

  return (
    <div className="dark min-h-screen flex flex-col bg-background text-foreground">
      {/* Header */}
      <header className="bg-card border-b border-border shadow-sm sticky top-0 z-10">
        <div className="max-w-screen-xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-md bg-primary/20 border border-primary/30 flex items-center justify-center">
              <ShieldAlert className="w-4 h-4 text-primary" />
            </div>
            <span className="font-display font-bold text-base tracking-tight text-foreground">
              ThreatShield<span className="text-primary"> AI</span>
            </span>
          </div>
          <div className="flex items-center gap-1.5">
            <Cpu className="w-3.5 h-3.5 text-muted-foreground" />
            <span className="text-xs text-muted-foreground font-mono">
              Random Forest v1.0
            </span>
          </div>
        </div>
      </header>

      {/* Body */}
      <div className="flex-1 flex max-w-screen-xl mx-auto w-full px-4 sm:px-6 py-6 gap-6">
        {/* Main Column */}
        <main className="flex-1 min-w-0 space-y-5">
          {/* Input Section */}
          <section
            className="rounded-xl border border-border bg-card p-5"
            data-ocid="email_input.panel"
          >
            <div className="flex items-center gap-2 mb-3">
              <Mail className="w-4 h-4 text-accent" />
              <span className="text-sm font-display font-semibold text-foreground">
                Paste Email Content
              </span>
            </div>
            <Textarea
              placeholder="Paste the full email content here (headers, body, and links)..."
              value={emailContent}
              onChange={(e) => setEmailContent(e.target.value)}
              className="min-h-[160px] font-mono text-sm resize-y bg-background border-input focus:border-accent transition-smooth"
              data-ocid="email_input.textarea"
            />
            <div className="flex items-center justify-between mt-3 gap-3 flex-wrap">
              <span className="text-xs text-muted-foreground">
                {emailContent.length > 0
                  ? `${emailContent.length} characters`
                  : "No content"}
              </span>
              <div className="flex gap-2 flex-wrap">
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={handleSample}
                  className="text-muted-foreground hover:text-foreground text-xs"
                  data-ocid="email_input.sample_button"
                >
                  Load sample phishing email
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    setEmailContent("");
                    setActiveResult(null);
                  }}
                  disabled={!emailContent && !activeResult}
                  data-ocid="email_input.clear_button"
                >
                  Clear
                </Button>
                <Button
                  size="sm"
                  onClick={handleAnalyze}
                  disabled={isPending || !emailContent.trim()}
                  className="bg-primary text-primary-foreground hover:bg-primary/90 transition-smooth"
                  data-ocid="email_input.analyze_button"
                >
                  {isPending ? (
                    <span className="flex items-center gap-1.5">
                      <span className="w-3.5 h-3.5 border-2 border-primary-foreground/40 border-t-primary-foreground rounded-full animate-spin" />
                      Analyzing…
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5">
                      <ShieldAlert className="w-3.5 h-3.5" /> Analyze Email
                    </span>
                  )}
                </Button>
              </div>
            </div>
          </section>

          {/* Loading State */}
          {isPending && (
            <div className="space-y-3" data-ocid="analysis.loading_state">
              <Skeleton className="h-48 w-full rounded-xl" />
              <Skeleton className="h-28 w-full rounded-lg" />
              <div className="grid grid-cols-2 gap-4">
                <Skeleton className="h-32 rounded-lg" />
                <Skeleton className="h-32 rounded-lg" />
              </div>
            </div>
          )}

          {/* Error State */}
          {isError && !isPending && (
            <div
              className="rounded-xl border border-destructive/40 bg-destructive/10 p-5 flex items-center gap-3"
              data-ocid="analysis.error_state"
            >
              <AlertTriangle className="w-5 h-5 text-destructive shrink-0" />
              <div>
                <p className="text-sm font-semibold text-destructive">
                  Analysis failed
                </p>
                <p className="text-xs text-muted-foreground mt-0.5">
                  The backend could not process this email. Please try again.
                </p>
              </div>
            </div>
          )}

          {/* Result */}
          {activeResult && !isPending && (
            <AnalysisResult result={activeResult} />
          )}

          {/* Empty / welcome state */}
          {!activeResult && !isPending && !isError && (
            <div
              className="rounded-xl border border-dashed border-border bg-muted/20 p-10 flex flex-col items-center justify-center text-center gap-3"
              data-ocid="analysis.empty_state"
            >
              <Shield className="w-10 h-10 text-muted-foreground/40" />
              <p className="text-sm font-display font-semibold text-muted-foreground">
                No scan yet
              </p>
              <p className="text-xs text-muted-foreground max-w-xs">
                Paste email content above and click Analyze to detect phishing,
                spam, and malicious links instantly.
              </p>
              <Button
                variant="outline"
                size="sm"
                onClick={handleSample}
                className="mt-2 text-xs"
                data-ocid="analysis.try_sample_button"
              >
                Try a sample phishing email
              </Button>
            </div>
          )}
        </main>

        {/* History Sidebar */}
        <ScanHistorySidebar
          history={history}
          isLoading={historyLoading}
          isClearing={clearing}
          activeResult={activeResult}
          onSelect={setActiveResult}
          onClear={handleClear}
        />
      </div>
    </div>
  );
}
