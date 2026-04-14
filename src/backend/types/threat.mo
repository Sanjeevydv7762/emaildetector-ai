module {
  public type Classification = {
    #Phishing;
    #Spam;
    #Suspicious;
    #Safe;
  };

  public type BlockStatus = {
    #Blocked;
    #NotBlocked;
    #Unknown;
  };

  public type FlaggedLink = {
    url : Text;
    isMalicious : Bool;
    blockStatus : BlockStatus;
  };

  public type SenderSignals = {
    spf : Bool;
    dkim : Bool;
    dmarc : Bool;
    domainTrust : Nat; // 0-100
  };

  public type ThreatAnalysisResult = {
    threatScore : Nat; // 0-100
    classification : Classification;
    flaggedLinks : [FlaggedLink];
    senderSignals : SenderSignals;
    threatExplanation : Text;
    indicators : [Text];
    timestamp : Int;
  };
};
