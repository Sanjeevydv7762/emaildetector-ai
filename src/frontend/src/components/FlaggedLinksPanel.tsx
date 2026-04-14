import { Badge } from "@/components/ui/badge";
import { BlockStatus } from "@/types/threat";
import type { FlaggedLink } from "@/types/threat";
import {
  CheckCircle2,
  ExternalLink,
  HelpCircle,
  Link2,
  XCircle,
} from "lucide-react";

function BlockStatusBadge({ status }: { status: BlockStatus | string }) {
  if (status === BlockStatus.Blocked || status === "Blocked") {
    return (
      <span className="link-badge-block">
        <XCircle className="w-3 h-3" /> Blocked
      </span>
    );
  }
  if (status === BlockStatus.NotBlocked || status === "NotBlocked") {
    return (
      <span className="link-badge-safe">
        <CheckCircle2 className="w-3 h-3" /> Clean
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-mono bg-muted text-muted-foreground">
      <HelpCircle className="w-3 h-3" /> Unknown
    </span>
  );
}

interface FlaggedLinksPanelProps {
  links: FlaggedLink[];
}

export function FlaggedLinksPanel({ links }: FlaggedLinksPanelProps) {
  if (links.length === 0) return null;

  const maliciousCount = links.filter((l) => l.isMalicious).length;

  return (
    <div
      className="rounded-lg border border-border bg-card p-4"
      data-ocid="flagged_links.panel"
    >
      <div className="flex items-center justify-between mb-3">
        <div className="flex items-center gap-2">
          <ExternalLink className="w-4 h-4 text-accent" />
          <span className="text-sm font-display font-semibold text-foreground">
            Flagged Links
          </span>
          <span className="text-xs text-muted-foreground font-normal">
            ({links.length} total
            {maliciousCount > 0 && (
              <span className="text-destructive">
                , {maliciousCount} malicious
              </span>
            )}
            )
          </span>
        </div>
      </div>

      {/* Table header */}
      <div className="flex items-center gap-2 px-2 pb-1.5 border-b border-border">
        <span className="text-xs font-mono uppercase tracking-wider text-muted-foreground flex-1">
          URL
        </span>
        <span className="text-xs font-mono uppercase tracking-wider text-muted-foreground w-20 text-right">
          Status
        </span>
      </div>

      <div className="mt-1.5 space-y-1" data-ocid="flagged_links.list">
        {links.map((link, i) => (
          <div
            key={link.url}
            className={`flex items-center gap-2 rounded-md p-2 text-sm ${
              link.isMalicious
                ? "bg-destructive/10 border border-destructive/30"
                : "bg-muted/20 border border-border"
            }`}
            data-ocid={`flagged_links.item.${i + 1}`}
          >
            <Link2
              className={`w-3.5 h-3.5 shrink-0 ${link.isMalicious ? "text-destructive" : "text-muted-foreground"}`}
            />
            <span className="font-mono text-xs break-all text-foreground/80 flex-1 min-w-0 truncate">
              {link.url}
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              {link.isMalicious && (
                <Badge
                  variant="destructive"
                  className="text-xs px-1.5 py-0 h-5"
                >
                  Malicious
                </Badge>
              )}
              <BlockStatusBadge status={link.blockStatus} />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
