import type { backendInterface, ThreatAnalysisResult, BlockStatus, Classification } from "../backend";

const phishingResult: ThreatAnalysisResult = {
  threatScore: BigInt(87),
  classification: "Phishing" as unknown as Classification,
  threatExplanation:
    "This email exhibits multiple high-risk phishing indicators. The sender domain does not match the claimed organization, SPF and DMARC checks failed, and the message contains urgency language designed to trigger immediate action. Two embedded links redirect to known malicious domains.",
  indicators: [
    "Sender domain spoofing detected",
    "Failed SPF authentication",
    "Failed DMARC policy",
    "Urgency language: 'Your account will be suspended'",
    "Mismatched display name vs actual sender",
    "Suspicious link redirects",
  ],
  flaggedLinks: [
    {
      url: "http://secure-login.evil-domain.ru/verify",
      isMalicious: true,
      blockStatus: "Blocked" as unknown as BlockStatus,
    },
    {
      url: "http://account-update.phish-site.com/reset",
      isMalicious: true,
      blockStatus: "Blocked" as unknown as BlockStatus,
    },
    {
      url: "https://legitimate-bank.com",
      isMalicious: false,
      blockStatus: "NotBlocked" as unknown as BlockStatus,
    },
  ],
  senderSignals: {
    spf: false,
    dkim: false,
    dmarc: false,
    domainTrust: BigInt(12),
  },
  timestamp: BigInt(Date.now()),
};

const safeResult: ThreatAnalysisResult = {
  threatScore: BigInt(4),
  classification: "Safe" as unknown as Classification,
  threatExplanation:
    "This email passed all authentication checks. The sender domain is verified, SPF, DKIM, and DMARC all pass, and no suspicious links or content patterns were detected.",
  indicators: ["All authentication checks passed", "No suspicious content detected"],
  flaggedLinks: [],
  senderSignals: {
    spf: true,
    dkim: true,
    dmarc: true,
    domainTrust: BigInt(95),
  },
  timestamp: BigInt(Date.now() - 3600000),
};

const spamResult: ThreatAnalysisResult = {
  threatScore: BigInt(54),
  classification: "Spam" as unknown as Classification,
  threatExplanation:
    "This email contains promotional spam patterns including excessive capitalization, prize claims, and unsubscribe evasion tactics.",
  indicators: ["Excessive promotional language", "Unsubscribe link missing", "All-caps subject line"],
  flaggedLinks: [
    {
      url: "http://click-here-win-prize.net/claim",
      isMalicious: false,
      blockStatus: "Unknown" as unknown as BlockStatus,
    },
  ],
  senderSignals: {
    spf: true,
    dkim: false,
    dmarc: false,
    domainTrust: BigInt(35),
  },
  timestamp: BigInt(Date.now() - 7200000),
};

export const mockBackend: backendInterface = {
  analyzeEmail: async (_emailContent: string) => phishingResult,
  clearHistory: async () => true,
  getScanHistory: async () => [phishingResult, safeResult, spamResult],
};
