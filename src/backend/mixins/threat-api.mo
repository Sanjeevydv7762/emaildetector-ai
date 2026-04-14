import Types "../types/threat";
import ThreatLib "../lib/threat";
import List "mo:core/List";

mixin (history : List.List<Types.ThreatAnalysisResult>) {

  let maxHistory : Nat = 20;

  public func analyzeEmail(emailContent : Text) : async Types.ThreatAnalysisResult {
    let result = ThreatLib.analyzeEmail(emailContent);

    // Add newest entry
    history.add(result);

    // Trim to maxHistory by dropping oldest (index 0) entries
    while (history.size() > maxHistory) {
      let arr = history.toArray();
      history.clear();
      var i : Nat = 1;
      while (i < arr.size()) {
        history.add(arr[i]);
        i += 1;
      };
    };

    result;
  };

  public query func getScanHistory() : async [Types.ThreatAnalysisResult] {
    // Return newest first
    history.reverse().toArray();
  };

  public func clearHistory() : async Bool {
    history.clear();
    true;
  };
};
