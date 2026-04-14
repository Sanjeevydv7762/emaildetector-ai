import {
  classificationColor,
  classificationLabel,
  getThreatLevel,
} from "@/types/threat";
import type { ThreatLevel } from "@/types/threat";

const COLOR_MAP: Record<ThreatLevel, string> = {
  safe: "#4ade80", // chart-1 green
  suspicious: "#60a5fa", // chart-4 cyan-blue
  warning: "#fb923c", // chart-3 orange
  critical: "#f87171", // destructive red
};

const LEVEL_LABELS: Record<ThreatLevel, string> = {
  safe: "SAFE",
  suspicious: "SUSPICIOUS",
  warning: "WARNING",
  critical: "PHISHING",
};

interface ThreatScoreGaugeProps {
  score: number;
  classification: string;
}

export function ThreatScoreGauge({
  score,
  classification,
}: ThreatScoreGaugeProps) {
  const level = getThreatLevel(score);
  const color = COLOR_MAP[level];

  // Arc gauge parameters — 270° sweep from -225° to 45°
  const cx = 100;
  const cy = 100;
  const r = 72;
  const sweepDeg = 270;
  const startAngle = -225;

  function polarToXY(deg: number, radius: number) {
    const rad = ((deg - 90) * Math.PI) / 180;
    return { x: cx + radius * Math.cos(rad), y: cy + radius * Math.sin(rad) };
  }

  function arcPath(startDeg: number, endDeg: number, radius: number) {
    const start = polarToXY(startDeg, radius);
    const end = polarToXY(endDeg, radius);
    const large = endDeg - startDeg > 180 ? 1 : 0;
    return `M ${start.x} ${start.y} A ${radius} ${radius} 0 ${large} 1 ${end.x} ${end.y}`;
  }

  const trackPath = arcPath(startAngle, startAngle + sweepDeg, r);
  const valueDeg = startAngle + (score / 100) * sweepDeg;
  const valuePath = score > 0 ? arcPath(startAngle, valueDeg, r) : "";

  // Tick marks at 0, 25, 50, 75, 100
  const ticks = [0, 25, 50, 75, 100];

  return (
    <div
      className="flex flex-col items-center gap-4"
      data-ocid="threat_gauge.panel"
    >
      <div className="relative">
        <svg
          width="200"
          height="160"
          viewBox="0 0 200 160"
          aria-label={`Threat score ${score}%`}
          role="img"
        >
          <title>Threat score {score}%</title>

          {/* Track */}
          <path
            d={trackPath}
            fill="none"
            stroke="currentColor"
            strokeWidth="10"
            strokeLinecap="round"
            className="text-muted/50"
          />

          {/* Value arc */}
          {valuePath && (
            <path
              d={valuePath}
              fill="none"
              stroke={color}
              strokeWidth="10"
              strokeLinecap="round"
              style={{
                filter: `drop-shadow(0 0 6px ${color}60)`,
                transition: "stroke-dasharray 0.7s ease",
              }}
            />
          )}

          {/* Tick marks */}
          {ticks.map((t) => {
            const deg = startAngle + (t / 100) * sweepDeg;
            const inner = polarToXY(deg, r - 9);
            const outer = polarToXY(deg, r + 9);
            return (
              <line
                key={t}
                x1={inner.x}
                y1={inner.y}
                x2={outer.x}
                y2={outer.y}
                stroke="currentColor"
                strokeWidth="1.5"
                className="text-border"
              />
            );
          })}

          {/* Tick labels */}
          {ticks.map((t) => {
            const deg = startAngle + (t / 100) * sweepDeg;
            const pos = polarToXY(deg, r + 20);
            return (
              <text
                key={t}
                x={pos.x}
                y={pos.y}
                textAnchor="middle"
                dominantBaseline="central"
                fontSize="8"
                fill="currentColor"
                className="text-muted-foreground font-mono"
                style={{
                  fontFamily: "var(--font-mono)",
                  fill: "oklch(var(--muted-foreground))",
                }}
              >
                {t}
              </text>
            );
          })}

          {/* Center score */}
          <text
            x={cx}
            y={cy - 8}
            textAnchor="middle"
            fontSize="30"
            fontWeight="bold"
            fill={color}
            style={{
              fontFamily: "var(--font-display)",
              filter: `drop-shadow(0 0 8px ${color}80)`,
            }}
          >
            {score}%
          </text>

          {/* Classification label */}
          <text
            x={cx}
            y={cy + 20}
            textAnchor="middle"
            fontSize="10"
            fontWeight="600"
            fill={color}
            letterSpacing="2"
            style={{ fontFamily: "var(--font-display)" }}
          >
            {classificationLabel(classification).toUpperCase()}
          </text>
        </svg>
      </div>

      {/* Level legend */}
      <div className="flex items-center gap-3 text-xs font-mono">
        {(["safe", "suspicious", "warning", "critical"] as ThreatLevel[]).map(
          (lvl) => (
            <span
              key={lvl}
              className={`flex items-center gap-1 ${level === lvl ? "opacity-100" : "opacity-40"}`}
              style={{ color: COLOR_MAP[lvl] }}
            >
              <span
                className="w-2 h-2 rounded-full"
                style={{ backgroundColor: COLOR_MAP[lvl] }}
              />
              {LEVEL_LABELS[lvl]}
            </span>
          ),
        )}
      </div>
    </div>
  );
}
