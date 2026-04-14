import Types "../types/threat";
import Text "mo:core/Text";
import Time "mo:core/Time";

module {

  // ─── Keyword Banks ───────────────────────────────────────────────────────────

  let phishingKeywords : [Text] = [
    "verify your account", "confirm your identity", "update your payment",
    "suspended account", "unusual activity", "click here to verify",
    "your account has been", "login attempt", "password reset required",
    "validate your email", "account verification", "billing information",
    "credit card details", "social security", "bank account number",
    "wire transfer", "money transfer", "bitcoin", "cryptocurrency",
    "gift card", "itunes card", "amazon gift", "act now", "limited time",
    "expires today", "final notice", "last warning", "action required",
    "your paypal", "your apple id", "your microsoft account",
    "dear customer", "dear user", "valued member",
  ];

  let urgencyWords : [Text] = [
    "urgent", "immediately", "asap", "right away", "within 24 hours",
    "within 48 hours", "deadline", "expire", "expires", "expiring",
    "time sensitive", "time-sensitive", "do not delay", "respond now",
    "act immediately", "critical", "emergency", "warning", "alert",
    "important notice", "must respond", "failure to respond",
  ];

  let spamKeywords : [Text] = [
    "free", "win", "winner", "won", "prize", "lottery", "jackpot",
    "congratulations", "selected", "chosen", "special offer",
    "limited offer", "exclusive deal", "discount", "sale", "buy now",
    "order now", "click below", "unsubscribe", "opt out",
    "make money", "earn extra", "work from home", "no experience",
    "guaranteed", "100% free", "risk free", "no obligation",
    "million dollars", "nigerian", "inheritance", "beneficiary",
    "unclaimed funds", "double your", "weight loss", "diet pill",
  ];

  let spoofingIndicators : [Text] = [
    "noreply@", "no-reply@", "donotreply@", "do-not-reply@",
    "support@", "security@", "admin@", "account@", "billing@",
    "paypal.com.verify", "apple.com.id", "microsoft.com.security",
    "amazon.com.account", "google.com.verify", "irs.gov.refund",
  ];

  let suspiciousLinkPatterns : [Text] = [
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
    "shorturl.at", "rebrand.ly", "buff.ly", "dlvr.it",
    "login-verify", "account-secure", "secure-login", "signin-verify",
    "update-billing", "confirm-account", "verify-email",
    "paypa1", "paypa-l", "amaz0n", "g00gle", "micros0ft",
    "arnazon", "goggle", "faceb00k", "appie", "netfl1x",
  ];

  let badTlds : [Text] = [
    ".xyz", ".top", ".club", ".online", ".site", ".website", ".space",
    ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".biz",
    ".info", ".loan", ".click", ".download", ".stream", ".racing",
    ".party", ".review", ".trade", ".science", ".work",
  ];

  let attachmentCues : [Text] = [
    "attached", "attachment", "see attached", "find attached",
    "attached file", "attached document", "invoice attached",
    "please open", "open the file", ".pdf attached", ".zip attached",
    "download the file", "download and open",
  ];

  // ─── Helpers ─────────────────────────────────────────────────────────────────

  func toLower(t : Text) : Text { t.toLower() };

  func countMatches(content : Text, keywords : [Text]) : Nat {
    let lower = toLower(content);
    keywords.foldLeft<Text, Nat>(
      0,
      func(acc, kw) {
        if (lower.contains(#text kw)) { acc + 1 } else { acc };
      },
    );
  };

  func hasPattern(content : Text, patterns : [Text]) : Bool {
    let lower = toLower(content);
    patterns.any(func(p) { lower.contains(#text p) });
  };

  // Extract URLs from text — look for http/https tokens
  func extractUrls(content : Text) : [Text] {
    let words = content.split(#char ' ');
    let urlList = words.toArray();
    urlList.filter(func(w) {
      let lw = toLower(w);
      lw.startsWith(#text "http://") or lw.startsWith(#text "https://") or lw.startsWith(#text "www.");
    });
  };

  func classifyUrl(url : Text) : Types.FlaggedLink {
    let lower = toLower(url);
    let isSuspiciousPattern = hasPattern(url, suspiciousLinkPatterns);
    let hasBadTld = badTlds.any(func(tld) { lower.contains(#text tld) });
    let isMalicious = isSuspiciousPattern or hasBadTld;
    let blockStatus : Types.BlockStatus = if (isMalicious) { #Blocked } else { #NotBlocked };
    { url; isMalicious; blockStatus };
  };

  // ─── Sender Signal Inference ──────────────────────────────────────────────────

  func parseSenderSignals(content : Text) : Types.SenderSignals {
    let lower = toLower(content);

    // Look for explicit header markers in pasted email content
    let spf = lower.contains(#text "spf=pass") or lower.contains(#text "spf: pass");
    let dkim = lower.contains(#text "dkim=pass") or lower.contains(#text "dkim: pass") or lower.contains(#text "dkim-signature");
    let dmarc = lower.contains(#text "dmarc=pass") or lower.contains(#text "dmarc: pass");

    // Domain trust: start at 70, deduct based on spoofing signals
    var trustScore : Nat = 70;

    // Check for reply-to mismatch heuristic
    let hasReplyToMismatch = lower.contains(#text "reply-to:") and
      (lower.contains(#text "gmail.com") or lower.contains(#text "yahoo.com") or
       lower.contains(#text "hotmail.com") or lower.contains(#text "outlook.com"));

    let hasFromSpoofing = hasPattern(content, spoofingIndicators);
    let hasFreeEmailFrom = lower.contains(#text "from: ") and
      (lower.contains(#text "@gmail.com") or lower.contains(#text "@yahoo.com") or
       lower.contains(#text "@hotmail.com"));

    if (hasReplyToMismatch) {
      if (trustScore >= 20) { trustScore := trustScore - 20 };
    };
    if (hasFromSpoofing) {
      if (trustScore >= 15) { trustScore := trustScore - 15 };
    };
    if (hasFreeEmailFrom) {
      if (trustScore >= 10) { trustScore := trustScore - 10 };
    };
    if (not spf) {
      if (trustScore >= 10) { trustScore := trustScore - 10 };
    };
    if (not dkim) {
      if (trustScore >= 5) { trustScore := trustScore - 5 };
    };

    { spf; dkim; dmarc; domainTrust = trustScore };
  };

  // ─── Indicator Generation ─────────────────────────────────────────────────────

  func buildIndicators(
    content : Text,
    phishCount : Nat,
    urgencyCount : Nat,
    spamCount : Nat,
    hasAttachmentCue : Bool,
    hasReplyToMismatch : Bool,
    hasSuspiciousLinks : Bool,
    senderSignals : Types.SenderSignals,
  ) : [Text] {
    let msgs : [var Text] = [var
      "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""
    ];
    var idx : Nat = 0;

    if (phishCount >= 3) {
      msgs[idx] := "Multiple phishing phrases detected (" # phishCount.toText() # " matches)";
      idx += 1;
    } else if (phishCount >= 1) {
      msgs[idx] := "Phishing language detected in email body";
      idx += 1;
    };

    if (urgencyCount >= 2) {
      msgs[idx] := "High-pressure urgency tactics found (" # urgencyCount.toText() # " urgency triggers)";
      idx += 1;
    } else if (urgencyCount == 1) {
      msgs[idx] := "Urgency language detected — pressure tactic often used in phishing";
      idx += 1;
    };

    if (spamCount >= 4) {
      msgs[idx] := "Heavy promotional/spam content (" # spamCount.toText() # " spam keywords)";
      idx += 1;
    } else if (spamCount >= 2) {
      msgs[idx] := "Promotional spam keywords present";
      idx += 1;
    };

    if (hasAttachmentCue) {
      msgs[idx] := "Email references attachments — potential malware delivery vector";
      idx += 1;
    };

    if (hasReplyToMismatch) {
      msgs[idx] := "Reply-To address differs from sender — possible impersonation";
      idx += 1;
    };

    if (hasSuspiciousLinks) {
      msgs[idx] := "Suspicious or obfuscated links detected in email body";
      idx += 1;
    };

    if (not senderSignals.spf) {
      msgs[idx] := "SPF authentication failed or not present — sender may be spoofed";
      idx += 1;
    };

    if (not senderSignals.dkim) {
      msgs[idx] := "DKIM signature missing — email integrity cannot be verified";
      idx += 1;
    };

    if (not senderSignals.dmarc) {
      msgs[idx] := "DMARC policy not detected — domain has no spoofing protection";
      idx += 1;
    };

    if (senderSignals.domainTrust < 40) {
      msgs[idx] := "Low sender domain trust score (" # senderSignals.domainTrust.toText() # "/100)";
      idx += 1;
    };

    let lower = toLower(content);
    if (lower.contains(#text "dear customer") or lower.contains(#text "dear user") or lower.contains(#text "valued member")) {
      msgs[idx] := "Generic salutation used — legitimate services address you by name";
      idx += 1;
    };

    if (lower.contains(#text "social security") or lower.contains(#text "ssn") or lower.contains(#text "bank account")) {
      msgs[idx] := "Request for sensitive personal/financial information";
      idx += 1;
    };

    // Collect only non-empty
    var result : [Text] = [];
    var i : Nat = 0;
    while (i < idx) {
      if (msgs[i] != "") {
        result := result.concat([msgs[i]]);
      };
      i += 1;
    };
    result;
  };

  // ─── Score Computation ────────────────────────────────────────────────────────

  func computeScore(
    phishCount : Nat,
    urgencyCount : Nat,
    spamCount : Nat,
    hasAttachmentCue : Bool,
    hasReplyToMismatch : Bool,
    flaggedLinks : [Types.FlaggedLink],
    senderSignals : Types.SenderSignals,
  ) : Nat {
    var score : Nat = 0;

    // Phishing keywords: up to 35 points
    let phishPoints = if (phishCount >= 5) { 35 } else if (phishCount >= 3) { 25 } else if (phishCount >= 1) { 15 } else { 0 };
    score += phishPoints;

    // Urgency: up to 20 points
    let urgencyPoints = if (urgencyCount >= 3) { 20 } else if (urgencyCount >= 2) { 14 } else if (urgencyCount >= 1) { 7 } else { 0 };
    score += urgencyPoints;

    // Spam keywords: up to 20 points
    let spamPoints = if (spamCount >= 6) { 20 } else if (spamCount >= 3) { 13 } else if (spamCount >= 1) { 6 } else { 0 };
    score += spamPoints;

    // Attachment cues: 8 points
    if (hasAttachmentCue) { score += 8 };

    // Reply-to mismatch: 10 points
    if (hasReplyToMismatch) { score += 10 };

    // Flagged/blocked links: up to 15 points
    let maliciousCount = flaggedLinks.foldLeft(0, func(acc : Nat, l : Types.FlaggedLink) : Nat {
      if (l.isMalicious) { acc + 1 } else { acc };
    });
    let linkPoints = if (maliciousCount >= 3) { 15 } else if (maliciousCount >= 2) { 11 } else if (maliciousCount >= 1) { 7 } else { 0 };
    score += linkPoints;

    // Sender signals: SPF/DKIM/DMARC failures — up to 15 points
    if (not senderSignals.spf) { score += 5 };
    if (not senderSignals.dkim) { score += 5 };
    if (not senderSignals.dmarc) { score += 5 };

    // Domain trust penalty: low trust adds up to 10 points
    if (senderSignals.domainTrust < 40) {
      score += 10;
    } else if (senderSignals.domainTrust < 60) {
      score += 5;
    };

    // Cap at 100
    if (score > 100) { 100 } else { score };
  };

  func classify(score : Nat) : Types.Classification {
    if (score >= 70) { #Phishing }
    else if (score >= 50) { #Spam }
    else if (score >= 30) { #Suspicious }
    else { #Safe };
  };

  func buildExplanation(classification : Types.Classification, score : Nat, indicators : [Text]) : Text {
    let classLabel = switch (classification) {
      case (#Phishing) { "Phishing" };
      case (#Spam) { "Spam" };
      case (#Suspicious) { "Suspicious" };
      case (#Safe) { "Safe" };
    };

    let base = "ThreatShield AI classified this email as " # classLabel # " with a threat score of " # score.toText() # "/100. ";

    let detail = if (indicators.size() == 0) {
      "No significant threat indicators were found."
    } else if (indicators.size() == 1) {
      "Key indicator: " # indicators[0] # "."
    } else {
      "Top indicators: " # indicators[0] # "; " # indicators[1] # "."
    };

    base # detail;
  };

  // ─── Public Entry Point ───────────────────────────────────────────────────────

  public func analyzeEmail(emailContent : Text) : Types.ThreatAnalysisResult {
    let lower = toLower(emailContent);

    let phishCount = countMatches(emailContent, phishingKeywords);
    let urgencyCount = countMatches(emailContent, urgencyWords);
    let spamCount = countMatches(emailContent, spamKeywords);
    let hasAttachmentCue = hasPattern(emailContent, attachmentCues);

    let hasReplyToMismatch = lower.contains(#text "reply-to:") and
      (lower.contains(#text "gmail.com") or lower.contains(#text "yahoo.com") or
       lower.contains(#text "hotmail.com") or lower.contains(#text "outlook.com"));

    let urls = extractUrls(emailContent);
    let flaggedLinks = urls.map(func(u) { classifyUrl(u) });

    let hasSuspiciousLinks = flaggedLinks.any(func(l) { l.isMalicious });

    let senderSignals = parseSenderSignals(emailContent);

    let score = computeScore(
      phishCount, urgencyCount, spamCount,
      hasAttachmentCue, hasReplyToMismatch,
      flaggedLinks, senderSignals,
    );

    let classification = classify(score);

    let indicators = buildIndicators(
      emailContent, phishCount, urgencyCount, spamCount,
      hasAttachmentCue, hasReplyToMismatch, hasSuspiciousLinks,
      senderSignals,
    );

    let explanation = buildExplanation(classification, score, indicators);

    {
      threatScore = score;
      classification;
      flaggedLinks;
      senderSignals;
      threatExplanation = explanation;
      indicators;
      timestamp = Time.now();
    };
  };
};
